;;; emacs-mobile-access.el --- Enroll devices for private services -*- lexical-binding: t -*-

;; SPDX-License-Identifier: GPL-3.0-or-later

;;; Commentary:

;; Clients sign a one-use challenge and the complete request envelope.
;; Only public keys are stored.  The calling package owns the operation
;; policy and checks permissions again when committing asynchronous work.

;;; Code:

(require 'emacs-mobile-bridge)
(require 'json)
(require 'seq)
(require 'subr-x)
(require 'url-util)

(defgroup emacs-mobile-access nil
  "Device access for private mobile services."
  :group 'comm)

(defcustom emacs-mobile-access-devices nil
  "Alist of service names and the device labels eligible for each.
Each label identifies one physical device across applications."
  :type '(alist :key-type string :value-type (repeat string)))

(defcustom emacs-mobile-access-file
  (expand-file-name "~/.local/share/emacs-mobile-bridge/devices.json")
  "Local registry of enrolled public keys."
  :type 'file)

(defcustom emacs-mobile-access-python "python3"
  "Python interpreter with the cryptography package installed."
  :type 'string)

(defconst emacs-mobile-access--script
  (expand-file-name "verify_mobile.py"
                    (file-name-directory
                     (file-truename (locate-library "emacs-mobile-access.el")))))

(defvar emacs-mobile-access--window nil)
(defvar emacs-mobile-access--pending nil)
(defvar emacs-mobile-access--challenges (make-hash-table :test #'equal))
(defvar emacs-mobile-access--approvals (make-hash-table :test #'equal))
(defvar emacs-mobile-access--serial 0)
(defvar emacs-mobile-access--seed nil)
(defvar emacs-mobile-access--process nil)
(defvar emacs-mobile-access--jobs (make-hash-table :test #'eql))
(defvar emacs-mobile-access--recent nil)

(defun emacs-mobile-access--note (request result)
  "Remember the operation name and RESULT of REQUEST, never its content."
  (when (equal "POST" (plist-get request :method))
    (let* ((record (plist-get request :enrollment))
           (path (plist-get request :path))
           (action (if (equal path "/api")
                       (let ((data (ignore-error json-parse-error
                                     (json-parse-string (plist-get request :body)))))
                         (and (hash-table-p data) (equal "act" (gethash "op" data))
                              (gethash "action" data)))
                     (string-remove-prefix "/api/" path))))
      (when (and (stringp action) (string-match-p "\\`[a-z-]+\\'" action))
        (push (format "%s   %-12s  %-10s  %-16s %s"
                      (format-time-string "%F %T") (alist-get 'device record)
                      (alist-get 'service record) action result)
              emacs-mobile-access--recent)
        (when (nthcdr 100 emacs-mobile-access--recent)
          (setcdr (nthcdr 99 emacs-mobile-access--recent) nil))))))

;;;###autoload
(defun emacs-mobile-access-recent ()
  "List recent mobile requests in this Emacs, newest first."
  (interactive)
  (with-output-to-temp-buffer "*Mobile actions*"
    (princ "Time                  Device        Service     Action           Response\n")
    (dolist (line emacs-mobile-access--recent) (princ line) (terpri))
    (princ "\nResponses describe requests. Check running sessions and sync for their outcomes.")))
(defvar emacs-mobile-access-revoke-hook nil
  "Functions called with a revoked enrollment record.")

(defun emacs-mobile-access--random ()
  "Derive a fresh opaque handle from a process-local random seed."
  (unless emacs-mobile-access--seed
    (let* ((default-directory temporary-file-directory)
           (seed (car (process-lines "openssl" "rand" "-hex" "32"))))
      (unless (and seed (string-match-p "\\`[a-f0-9]\\{64\\}\\'" seed))
        (error "Failed to initialize mobile access"))
      (setq emacs-mobile-access--seed seed)))
  (secure-hash 'sha256 (format "%s:%d" emacs-mobile-access--seed
                               (cl-incf emacs-mobile-access--serial))))

(defun emacs-mobile-access--keyboard (command)
  "Require a direct command-loop key for COMMAND."
  (unless (and (eq this-command command) (not inhibit-quit)
               (not executing-kbd-macro)
               (or (integerp last-input-event)
                   (and last-input-event (symbolp last-input-event))))
    (user-error "Use the Emacs keyboard")))

(defun emacs-mobile-access--devices ()
  "Read the local public key registry."
  (when (file-exists-p emacs-mobile-access-file)
    (with-temp-buffer
      (set-buffer-multibyte nil)
      (insert-file-contents-literally emacs-mobile-access-file)
      (json-parse-string (decode-coding-string (buffer-string) 'utf-8-unix)
                         :object-type 'alist :array-type 'list))))

(defun emacs-mobile-access--store (records)
  "Atomically replace the registry with RECORDS."
  (let ((dir (file-name-directory emacs-mobile-access-file)))
    (unless (file-directory-p dir)
      (make-directory dir t)
      (set-file-modes dir #o700))
    (let ((tmp (make-temp-file (expand-file-name ".devices-" dir))))
      (unwind-protect
          (let ((coding-system-for-write 'binary))
            (set-file-modes tmp #o600)
            (write-region (json-serialize (vconcat records)) nil tmp nil 'silent)
            (rename-file tmp emacs-mobile-access-file t))
        (when (file-exists-p tmp) (delete-file tmp))))))

(defun emacs-mobile-access-active-p (record)
  "Return non-nil if RECORD remains authorized."
  (and record
       (member (alist-get 'device record)
               (cdr (assoc (alist-get 'service record) emacs-mobile-access-devices)))
       (member record (emacs-mobile-access--devices)) t))

;;;###autoload
(defun emacs-mobile-access-pair ()
  "Open a two-minute enrollment window for one app and device."
  (interactive)
  (emacs-mobile-access--keyboard 'emacs-mobile-access-pair)
  (let* ((service (completing-read "Application: " emacs-mobile-access-devices nil t))
         (device (completing-read "Device: " (cdr (assoc service emacs-mobile-access-devices))
                                  nil t)))
    (setq emacs-mobile-access--pending nil
          emacs-mobile-access--window (list service device (+ (float-time) 120)))
    (message "Tap Pair in %s on %s, then M-x emacs-mobile-access-confirm" service device)))

(defun emacs-mobile-access--same (record service device)
  "Return non-nil for RECORD of SERVICE on DEVICE."
  (and (equal (alist-get 'service record) service)
       (equal (alist-get 'device record) device)))

;;;###autoload
(defun emacs-mobile-access-confirm ()
  "Enroll the pending public keys after comparing codes on both screens."
  (interactive)
  (emacs-mobile-access--keyboard 'emacs-mobile-access-confirm)
  (let ((record emacs-mobile-access--pending)
        (window emacs-mobile-access--window))
    (unless (and record window (< (float-time) (nth 2 window)))
      (user-error "No current pairing request"))
    (unwind-protect
        (when (and (yes-or-no-p
                    (format "Does %s on %s show %s? Replace this app's pairing? "
                            (car window) (cadr window) (alist-get 'code record)))
                   (eq record emacs-mobile-access--pending)
                   (eq window emacs-mobile-access--window)
                   (< (float-time) (nth 2 window)))
          (let* ((records (emacs-mobile-access--devices))
                 (old (seq-filter (lambda (entry)
                                    (emacs-mobile-access--same entry (car window) (cadr window)))
                                  records))
                 (others (seq-difference records old #'equal)))
            (when (seq-some (lambda (entry)
                              (seq-intersection (mapcar (lambda (k) (alist-get k record))
                                                       '(control alerts))
                                                (mapcar (lambda (k) (alist-get k entry))
                                                        '(control alerts)) #'equal))
                            others)
              (user-error "This key is already enrolled elsewhere"))
            (emacs-mobile-access--store (cons record others))
            (dolist (entry old) (emacs-mobile-access--disconnect entry))
            (message "Paired %s on %s" (car window) (cadr window))))
      (setq emacs-mobile-access--window nil emacs-mobile-access--pending nil))))

;;;###autoload
(defun emacs-mobile-access-revoke (&optional single)
  "Revoke a device across applications, or one app with prefix SINGLE."
  (interactive "P")
  (emacs-mobile-access--keyboard 'emacs-mobile-access-revoke)
  (let* ((all (emacs-mobile-access--devices))
         (device (completing-read "Revoke device: "
                                  (delete-dups (mapcar (lambda (r) (alist-get 'device r)) all))
                                  nil t))
         (service (and single (completing-read "Application: " emacs-mobile-access-devices nil t))))
    (when (yes-or-no-p (format "Revoke %s on %s? " (or service "all apps") device))
      (emacs-mobile-access--revoke device service))))

(defun emacs-mobile-access--disconnect (entry)
  "Cancel outstanding work and confirmations for ENTRY."
  (let ((id (alist-get 'id entry)))
    (maphash (lambda (handle record)
               (when (equal (cadr record) id)
                 (remhash handle emacs-mobile-access--approvals)))
             emacs-mobile-access--approvals)
    (dolist (proc (process-list))
      (when (equal id (process-get proc :mobile-enrollment))
        (emacs-mobile-bridge--close proc))))
  (run-hook-with-args 'emacs-mobile-access-revoke-hook entry))

(defun emacs-mobile-access--revoke (device service)
  "Remove DEVICE from SERVICE or, when nil, from every service."
  (let* ((all (emacs-mobile-access--devices))
         (old (seq-filter (lambda (entry)
                            (and (equal (alist-get 'device entry) device)
                                 (or (not service) (equal service (alist-get 'service entry)))))
                          all)))
    (setq emacs-mobile-access--pending nil emacs-mobile-access--window nil)
    (emacs-mobile-access--store (seq-difference all old #'equal))
    (dolist (entry old)
      (emacs-mobile-access--disconnect entry))
    (message "Revoked %s on %s. Check active sessions for work already started"
             (mapconcat (lambda (e) (alist-get 'service e)) old ", ") device)))

(defun emacs-mobile-access--json (status value)
  "Return JSON VALUE with HTTP STATUS."
  (list status "application/json; charset=utf-8"
        (decode-coding-string (json-serialize value) 'utf-8-unix)))

(defun emacs-mobile-access--denied ()
  "Return an access refusal."
  (emacs-mobile-access--json "403 Forbidden" '(:error "Access denied. Check pairing.")))

(defun emacs-mobile-access--enroll (service origin body)
  "Reserve one pending request from SERVICE at ORIGIN with BODY."
  (let ((window emacs-mobile-access--window))
    (unless (and (equal service (car window)) (not emacs-mobile-access--pending)
                 (< (float-time) (nth 2 window)) (< (length body) 512))
      (error "Pairing closed"))
    (let* ((keys (split-string body "\n"))
           (code (upcase (substring (secure-hash 'sha256 body) 0 12))))
      (unless (and (= 2 (length keys)) (not (equal (car keys) (cadr keys)))
                   (seq-every-p (lambda (k)
                                  (and (string-match-p "\\`[A-Za-z0-9+/=]+\\'" k)
                                       (= 91 (length (base64-decode-string k))))) keys))
        (error "Invalid key pair"))
      (setq emacs-mobile-access--pending
            `((service . ,service) (device . ,(cadr window)) (origin . ,origin)
              (control . ,(car keys)) (alerts . ,(cadr keys))
              (code . ,code) (id . ,(emacs-mobile-access--random))))
      (emacs-mobile-access--json "200 OK" (list :code code)))))

(defun emacs-mobile-access--issue (table value lifetime)
  "Keep VALUE in TABLE for LIFETIME seconds and return its handle."
  (let ((now (float-time))
        (handle (emacs-mobile-access--random)))
    (maphash (lambda (k v) (when (<= (car v) now) (remhash k table))) table)
    (when (>= (hash-table-count table) 512) (error "Too many outstanding requests"))
    (puthash handle (cons (+ now lifetime) value) table)
    handle))

(defun emacs-mobile-access--take (table handle)
  "Consume HANDLE from TABLE, rejecting expired requests."
  (let ((entry (gethash handle table)))
    (remhash handle table)
    (and entry (< (float-time) (car entry)) (cdr entry))))

(defun emacs-mobile-access-confirm-action (request title text basis action)
  "Ask the device to confirm TITLE and TEXT for REQUEST before ACTION.
Call only after validating the operation.  BASIS names every piece
of current state the act depends on.  Recompute it on the second call."
  (let* ((record (plist-get request :enrollment))
         (proof (plist-get request :confirmation))
         (stamp (list (alist-get 'id record) (plist-get request :operation)
                      title text basis)))
    (unless (and (eq (plist-get request :access) 'control)
                 (emacs-mobile-access-active-p record) (stringp text) (not (string-empty-p text)))
      (error "No interactive access"))
    (if (not proof)
        (emacs-mobile-access--json
         "428 Precondition Required"
         (list :title title :text text
               :approval (emacs-mobile-access--issue emacs-mobile-access--approvals stamp 120)))
      (if (equal stamp (emacs-mobile-access--take emacs-mobile-access--approvals proof))
          (funcall action)
        (emacs-mobile-access--json "409 Conflict" '(:error "Request changed. Review again."))))))

(defun emacs-mobile-access--filter (proc data)
  "Deliver complete verifier lines from PROC and keep partial DATA."
  (let ((lines (split-string (concat (process-get proc :partial) data) "\n")))
    (process-put proc :partial (car (last lines)))
    (dolist (line (butlast lines))
      (pcase-let* ((`(,number ,ok) (split-string line " "))
                   (id (string-to-number number))
                   (job (gethash id emacs-mobile-access--jobs)))
        (when (and job (eq proc (car job)))
          (remhash id emacs-mobile-access--jobs)
          (funcall (cdr job) (equal ok "1")))))))

(defun emacs-mobile-access--worker ()
  "Return the asynchronous public key verifier."
  (unless (and (processp emacs-mobile-access--process)
               (process-live-p emacs-mobile-access--process))
    (let ((default-directory temporary-file-directory))
      (setq emacs-mobile-access--process
            (make-process
             :name "mobile-verifier" :connection-type 'pipe :noquery t
             :coding 'utf-8-unix :filter #'emacs-mobile-access--filter
             :command (list emacs-mobile-access-python "-I" "-u" emacs-mobile-access--script)
             :sentinel (lambda (proc _)
                         (unless (process-live-p proc)
                           (maphash (lambda (id job)
                                      (when (eq proc (car job))
                                        (remhash id emacs-mobile-access--jobs)
                                        (funcall (cdr job) nil)))
                                    emacs-mobile-access--jobs)))))))
  emacs-mobile-access--process)

(defun emacs-mobile-access--verify (key sig message callback)
  "Check KEY and SIG against MESSAGE and report to CALLBACK."
  (let* ((proc (emacs-mobile-access--worker))
         (id (cl-incf emacs-mobile-access--serial)))
    (puthash id (cons proc callback) emacs-mobile-access--jobs)
    (condition-case nil
        (process-send-string proc (concat (json-serialize (vector id key sig message)) "\n"))
      (error (remhash id emacs-mobile-access--jobs) (funcall callback nil)))
    (lambda () (remhash id emacs-mobile-access--jobs))))

(defun emacs-mobile-access--call (handler request finish)
  "Run HANDLER on REQUEST, delivering a response to FINISH."
  (let* ((presence (and (eq 'control (plist-get request :access))
                        (equal "GET" (plist-get request :method))
                        (equal "/api/presence" (plist-get request :path))))
         (result (if presence (emacs-mobile-access--json "200 OK" '(:active t))
                   (funcall handler request)))
         (deliver (lambda (reply)
                    (emacs-mobile-access--note request (car reply))
                    (funcall finish reply))))
    (if (eq (car result) :defer)
        (funcall (cadr result) deliver)
      (funcall deliver result)
      nil)))

(defun emacs-mobile-access--inner (body record role)
  "Decode signed BODY for RECORD with ROLE, keeping approval out of the page."
  (let* ((print-length nil)
         (print-level nil)
         (data (json-parse-string body :null-object nil))
         (target (gethash "path" data))
         (query (string-search "?" target))
         (method (gethash "method" data))
         (content (gethash "body" data)))
    (unless (and (member method '("GET" "POST"))
                 (string-match-p "\\`/api\\(?:/[-a-z]+\\)?\\(?:\\?[^#\r\n]*\\)?\\'" target)
                 (stringp content))
      (error "Invalid mobile request"))
    (list :enrollment record :access role :method method
          :path (substring target 0 query)
          :query (and query (url-parse-query-string (substring target (1+ query))))
          :confirmation (gethash "approval" data)
          :operation (secure-hash 'sha256 (encode-coding-string
                                           (prin1-to-string (list method target content)) 'utf-8-unix))
          :body content)))

(defun emacs-mobile-access--signed (service origin request handler)
  "Verify REQUEST for SERVICE at ORIGIN and dispatch to HANDLER."
  (let* ((headers (plist-get request :headers))
         (key (cdr (assoc "x-mobile-key" headers)))
         (sig (cdr (assoc "x-mobile-signature" headers)))
         (nonce (cdr (assoc "x-mobile-challenge" headers)))
         (body (plist-get request :body))
         (issued (emacs-mobile-access--take emacs-mobile-access--challenges nonce))
         (record (and key
                      (seq-find (lambda (r)
                                  (and (equal service (alist-get 'service r))
                                       (equal origin (alist-get 'origin r))
                                       (member key (list (alist-get 'control r) (alist-get 'alerts r)))))
                                (emacs-mobile-access--devices))))
         (role (if (equal key (alist-get 'control record)) 'control 'alerts)))
    (unless (and (equal issued (list service origin)) sig (< (length sig) 128)
                 (emacs-mobile-access-active-p record))
      (error "Not enrolled"))
    (let ((message (string-join
                    (list "mobile-v1" service origin nonce
                          (secure-hash 'sha256 (encode-coding-string body 'utf-8-unix))) "\n")))
      (list :defer
            (lambda (finish)
              (let* ((denied (emacs-mobile-access--denied))
                     (answer (lambda (reply)
                               (funcall finish
                                        (if (ignore-errors (emacs-mobile-access-active-p record))
                                            reply denied))))
                     (cleanup nil)
                     (cancel
                      (emacs-mobile-access--verify
                       key sig message
                       (lambda (valid)
                         (condition-case nil
                             (if (and valid (emacs-mobile-access-active-p record))
                                 (progn
                                   (when-let* ((conn (plist-get request :connection)))
                                     (process-put conn :mobile-enrollment (alist-get 'id record)))
                                   (setq cleanup
                                         (emacs-mobile-access--call
                                          handler (emacs-mobile-access--inner body record role)
                                          answer)))
                               (funcall finish denied))
                           (error (funcall finish denied)))))))
                (list :cancel (lambda ()
                                (funcall cancel)
                                (when (eq (car-safe cleanup) :cancel)
                                  (funcall (cadr cleanup)))))))))))

(defun emacs-mobile-access-page (html)
  "Supply the native channel to a self-contained HTML page."
  (let ((client (expand-file-name "mobile.js"
                                  (file-name-directory emacs-mobile-access--script))))
    (with-temp-buffer
      (insert html)
      (goto-char (point-min))
      (search-forward "<script>")
      (insert-file-contents client)
      (list "200 OK" "text/html; charset=utf-8" (buffer-string)))))

(defun emacs-mobile-access-dispatch (service origin request page handler)
  "Serve PAGE and signed REQUEST for SERVICE at ORIGIN.
HANDLER receives a decoded request.  It must check the access role
and permit only its own operations.  PAGE is a public shell with no data."
  (condition-case nil
      (let* ((headers (plist-get request :headers))
             (caller (cdr (assoc "origin" headers)))
             (method (plist-get request :method))
             (path (plist-get request :path)))
        (unless (and (string-match-p "\\`https://[a-z0-9.-]+\\(?::[0-9]+\\)?\\'" origin)
                     (equal (cdr (assoc "host" headers)) (substring origin 8))
                     (or (null caller) (equal caller origin))
                     (not (plist-get request :query)))
          (error "Wrong origin"))
        (cond
         ((and (equal method "GET") (equal path "/")) (funcall page))
         ((and (equal method "GET") (equal path "/challenge"))
          (emacs-mobile-access--json
           "200 OK" (list :challenge (emacs-mobile-access--issue
                                      emacs-mobile-access--challenges (list service origin) 60))))
         ((and (equal method "POST") (equal path "/enroll"))
          (emacs-mobile-access--enroll service origin (plist-get request :body)))
         ((and (equal method "POST") (equal path "/mobile"))
          (emacs-mobile-access--signed service origin request handler))
         (t (emacs-mobile-access--denied))))
    (error (emacs-mobile-access--denied))))

(provide 'emacs-mobile-access)
;;; emacs-mobile-access.el ends here
