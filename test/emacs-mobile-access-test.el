;;; emacs-mobile-access-test.el --- Test app enrollment -*- lexical-binding: t -*-
;; SPDX-License-Identifier: GPL-3.0-or-later
;;; Commentary:
;; Disposable registry and signing keys.  No device or user configuration.
;;; Code:

(require 'ert)
(require 'emacs-mobile-access)

(defmacro mobile-test--with-devices (&rest body)
  "Run BODY in a temporary registry."
  (declare (indent 0))
  `(let* ((dir (make-temp-file "mobile-test" t))
          (emacs-mobile-access-file (expand-file-name "devices" dir))
          (emacs-mobile-access--approvals (make-hash-table :test #'equal))
          (emacs-mobile-access--challenges (make-hash-table :test #'equal))
          (emacs-mobile-access--window nil)
          (emacs-mobile-access--pending nil)
          (emacs-mobile-access-revoke-hook nil)
          (emacs-mobile-access-devices '(("A" "Phone" "Tablet") ("P" "Phone"))))
     (unwind-protect (progn ,@body)
       (delete-directory dir t))))

(ert-deftest mobile-test-revocation ()
  (mobile-test--with-devices
    (let* ((a '((service . "A") (device . "Phone") (id . "a")))
           (p '((service . "P") (device . "Phone") (id . "p")))
           (tab '((service . "A") (device . "Tablet") (id . "t")))
           (wrong '((service . "P") (device . "Tablet") (id . "x")))
           (request (list :access 'control :enrollment a :operation "edit"))
           (preview (lambda (r state)
                      (emacs-mobile-access-confirm-action
                       r "Title" "México" state (lambda () 'applied)))))
      (emacs-mobile-access--store (list a p tab wrong))
      (should-not (emacs-mobile-access-active-p wrong))
      (should-error (funcall preview (list :enrollment a :access 'alerts) 1))
      (dolist (trial '(changed replaced approved revoked))
        (let* ((reply (funcall preview request 1))
               (code (gethash "approval" (json-parse-string (nth 2 reply))))
               (copy (plist-put (copy-sequence request) :confirmation code)))
          (should (equal "428 Precondition Required" (car reply)))
          (pcase trial
            ('changed (should (equal "409 Conflict" (car (funcall preview copy 2)))))
            ('replaced (should (equal "409 Conflict"
                                      (car (funcall preview (plist-put copy :operation "x") 1)))))
            ('approved (should (eq 'applied (funcall preview copy 1))))
            ('revoked
             (emacs-mobile-access--revoke "Phone" nil)
             (should-not (gethash code emacs-mobile-access--approvals))
             (should-error (funcall preview copy 1))))
          (when (emacs-mobile-access-active-p a)
            (should (equal "409 Conflict" (car (funcall preview copy 1)))))))
      (should-not (emacs-mobile-access-active-p a))
      (should-not (emacs-mobile-access-active-p p))
      (should (emacs-mobile-access-active-p tab))
      (emacs-mobile-access--store (list a p tab))
      (emacs-mobile-access--revoke "Phone" "A")
      (should (emacs-mobile-access-active-p p))
      (should-not (emacs-mobile-access-active-p a))
      (let ((future (+ (float-time) 90000)))
        (cl-letf (((symbol-function 'float-time) (lambda (&rest _) future)))
          (should (emacs-mobile-access-active-p p)))))))

(ert-deftest mobile-test-request ()
  (mobile-test--with-devices
    (let* ((origin "https://host:443")
           (body "{\"method\":\"POST\",\"path\":\"/api\",\"body\":\"café\"}")
           (issue (lambda () (emacs-mobile-access--issue
                              emacs-mobile-access--challenges (list "A" origin) 60)))
           (nonce (funcall issue))
           (second (funcall issue))
           (keys (process-lines
                  "python3" "-I" "-c"
                  "import sys, base64, hashlib
from cryptography.hazmat.primitives import serialization as s, hashes
from cryptography.hazmat.primitives.asymmetric import ec
def show(x): print(base64.b64encode(x).decode())
a,b=(ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
for k in a,b: show(k.public_key().public_bytes(s.Encoding.DER,s.PublicFormat.SubjectPublicKeyInfo))
for nonce in sys.argv[2:]:
 m='mobile-v1\\nA\\nhttps://host:443\\n'+nonce+'\\n'+hashlib.sha256(sys.argv[1].encode()).hexdigest()
 show(a.sign(m.encode(),ec.ECDSA(hashes.SHA256())))"
                  body nonce second))
           (request (list :method "POST" :path "/mobile" :body body
                          :headers (list (cons "host" "host:443")
                                         (cons "x-mobile-key" (car keys))
                                         (cons "x-mobile-signature" (nth 2 keys))
                                         (cons "x-mobile-challenge" nonce))))
           (send (lambda (app)
                   (let* ((r (emacs-mobile-access-dispatch
                              app origin request #'ignore
                              (lambda (inner)
                                (list "200 OK" (plist-get inner :access)))))
                          (reply (unless (eq (car r) :defer) r)))
                     (unless reply
                       (funcall (cadr r) (lambda (answer) (setq reply answer)))
                       (dotimes (_ 60) (unless reply (accept-process-output nil 0.05))))
                     reply))))
      (setq emacs-mobile-access--window (list "A" "Phone" (+ (float-time) 20)))
      (emacs-mobile-access--enroll "A" origin (string-join (seq-take keys 2) "\n"))
      (emacs-mobile-access--store (list emacs-mobile-access--pending))
      (should (equal (funcall send "A") '("200 OK" control)))
      (should (equal (car (funcall send "A")) "403 Forbidden"))
      (setf (alist-get "x-mobile-challenge" (plist-get request :headers) nil nil #'equal) second
            (alist-get "x-mobile-signature" (plist-get request :headers) nil nil #'equal) (nth 3 keys)
            (plist-get request :body) (concat body " "))
      (should (equal (car (funcall send "A")) "403 Forbidden"))
      (should (equal (car (funcall send "P")) "403 Forbidden")))))

(provide 'emacs-mobile-access-test)
;;; emacs-mobile-access-test.el ends here
