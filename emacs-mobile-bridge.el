;;; emacs-mobile-bridge.el --- Serve private phone interfaces from Emacs -*- lexical-binding: t -*-

;; Copyright (C) 2026 Pablo Stafforini

;; Author: Pablo Stafforini
;; URL: https://github.com/benthamite/emacs-mobile-bridge
;; Version: 0.1
;; Package-Requires: ((emacs "29.1"))
;; Keywords: comm, tools

;; This file is NOT part of GNU Emacs.

;; This program is free software; you can redistribute it and/or modify
;; it under the terms of the GNU General Public License as published by
;; the Free Software Foundation, either version 3 of the License, or
;; (at your option) any later version.
;;
;; This program is distributed in the hope that it will be useful,
;; but WITHOUT ANY WARRANTY; without even the implied warranty of
;; MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
;; GNU General Public License for more details.
;;
;; You should have received a copy of the GNU General Public License
;; along with this program.  If not, see <https://www.gnu.org/licenses/>.

;;; Commentary:

;; A small HTTP transport for an Emacs package's own mobile interface.
;; Each listener has its own peer check, dispatch function and clients.
;; The package must authorize every route.  Put TLS in front of loopback.

;;; Code:

(require 'cl-lib)
(require 'url-util)

(define-error 'emacs-mobile-bridge-invalid "Invalid phone request")

(cl-defun emacs-mobile-bridge-start (name port peer dispatch
                                         &key (host "127.0.0.1") (idle 60)
                                         (limit 65536) (backlog 128)
                                         (clients 32) headers)
  "Start a listener called NAME on IPv4 HOST and PORT and return its process.
Use t for PORT to have the OS choose a port.  PEER must accept the
remote address vector before DISPATCH can see a request.  DISPATCH
receives a plist as returned by `emacs-mobile-bridge-parse'.  Return
a list (STATUS TYPE BODY) with optional extra header pairs as its
fourth element, or (:defer FUNCTION).  FUNCTION receives a single-use
reply callback and may return (:cancel FUNCTION) for disconnects.
HEADERS, if given, supplies extra headers per reply.
IDLE bounds the lifetime in seconds of an unfinished request or idle
connection.  LIMIT bounds the input buffer in bytes.  BACKLOG limits
queued connections and CLIENTS bounds the number of connected peers.
The caller owns authorization, including Host and Origin checks."
  (let ((server (make-network-process
                 :name name :server backlog :host host :service port
                 :family 'ipv4 :coding 'binary :noquery t
                 :filter #'emacs-mobile-bridge--filter
                 :sentinel #'emacs-mobile-bridge--sentinel
                 :log #'emacs-mobile-bridge--accept)))
    (process-put server :bridge-options
                 (list :peer peer :dispatch dispatch :idle idle :limit limit
                       :clients clients :headers headers))
    server))

(defun emacs-mobile-bridge-stop (server)
  "Stop SERVER and close just the connections it accepted."
  (when server
    (dolist (client (process-list))
      (when (eq (process-get client :bridge-parent) server)
        (emacs-mobile-bridge--close client)))
    (when (process-live-p server)
      (delete-process server))))

(defun emacs-mobile-bridge--accept (server client _message)
  "Set up CLIENT if SERVER accepts it."
  (let ((options (process-get server :bridge-options)))
    (if (and options
             (< (cl-count server (process-list)
                          :key (lambda (p) (process-get p :bridge-parent)))
                (plist-get options :clients))
             (ignore-errors (funcall (plist-get options :peer)
                                     (process-contact client :remote))))
        (progn
          (let ((buf (generate-new-buffer " *mobile-request*" t)))
            (with-current-buffer buf
              (set-buffer-multibyte nil)
              (buffer-disable-undo))
            (process-put client :bridge-input buf))
          (process-put client :bridge-parent server)
          (process-put client :bridge-options options)
          (emacs-mobile-bridge--arm client))
      (delete-process client))))

(defun emacs-mobile-bridge--sentinel (proc _event)
  "Release state for a disconnected PROC."
  (unless (process-live-p proc)
    (emacs-mobile-bridge--close proc)))

(defun emacs-mobile-bridge--close (proc)
  "Release timers and buffered input for PROC."
  (when-let* ((timer (process-get proc :bridge-timer)))
    (cancel-timer timer))
  (when-let* ((buf (process-get proc :bridge-input)))
    (when (buffer-live-p buf) (kill-buffer buf)))
  (process-put proc :bridge-busy nil)
  (when-let* ((cancel (process-get proc :bridge-cleanup)))
    (process-put proc :bridge-cleanup nil)
    (ignore-errors (funcall cancel)))
  (dolist (key '(:bridge-timer :bridge-parent :bridge-frame :bridge-input))
    (process-put proc key nil))
  (when (process-live-p proc)
    (delete-process proc)))

(defun emacs-mobile-bridge--arm (proc)
  "Set a deadline for PROC, including while a response is deferred."
  (when-let* ((timer (process-get proc :bridge-timer)))
    (cancel-timer timer))
  (let ((idle (plist-get (process-get proc :bridge-options) :idle)))
    (process-put proc :bridge-timer
                 (run-at-time idle nil #'emacs-mobile-bridge--close proc))))

(defun emacs-mobile-bridge--filter (proc data)
  "Append binary DATA to the bounded, unibyte buffer of PROC."
  (let ((buf (process-get proc :bridge-input))
        (options (process-get proc :bridge-options)))
    (if (not (and buf (buffer-live-p buf)))
        (emacs-mobile-bridge--close proc)
      (with-current-buffer buf
        (if (> (+ (buffer-size) (length data)) (plist-get options :limit))
            (emacs-mobile-bridge--close proc)
          (goto-char (point-max))
          (insert data)
          (emacs-mobile-bridge--serve proc))))))

(defun emacs-mobile-bridge--serve (proc)
  "Serve the next complete request from PROC in order."
  (unless (process-get proc :bridge-busy)
    (condition-case err
        (let* ((options (process-get proc :bridge-options))
               (request (emacs-mobile-bridge--take proc (plist-get options :limit))))
          (when request
            (emacs-mobile-bridge--dispatch proc options request)))
      (emacs-mobile-bridge-invalid (emacs-mobile-bridge--close proc))
      (error (emacs-mobile-bridge--failed proc err)))))

(defun emacs-mobile-bridge--failed (proc err)
  "Close PROC and log the type of internal error ERR without request data."
  (when (process-live-p proc)
    (let ((inhibit-message t))
      (message "Mobile request failed in %s (%s)" (process-name proc) (car err))))
  (emacs-mobile-bridge--close proc))

(defun emacs-mobile-bridge--take (proc limit)
  "Consume a complete request from PROC, enforcing LIMIT."
  (with-current-buffer (process-get proc :bridge-input)
    (let ((frame (or (process-get proc :bridge-frame)
                     (emacs-mobile-bridge--frame
                      (buffer-substring-no-properties 1 (min (point-max) 16389)) limit))))
      (process-put proc :bridge-frame frame)
      (when (and frame (>= (buffer-size) (plist-get frame :length)))
        (let* ((end (1+ (plist-get frame :length)))
               (body (buffer-substring-no-properties (1+ (plist-get frame :start)) end)))
          (delete-region 1 end)
          (process-put proc :bridge-frame nil)
          (plist-put frame :body (decode-coding-string body 'utf-8-unix)))))))

(defun emacs-mobile-bridge--dispatch (proc options request)
  "Handle REQUEST for PROC with its listener's OPTIONS."
  (let* ((token (list (plist-get request :keep-alive)))
         (finish (apply-partially #'emacs-mobile-bridge--finish proc token)))
    (process-put proc :bridge-busy token)
    (emacs-mobile-bridge--arm proc)
    (let ((answer (funcall (plist-get options :dispatch)
                           (plist-put request :connection proc))))
      (if (eq (car answer) :defer)
          (let ((cleanup (funcall (cadr answer) finish)))
            (when (and (eq (car-safe cleanup) :cancel)
                       (eq token (process-get proc :bridge-busy)))
              (process-put proc :bridge-cleanup (cadr cleanup))))
        (funcall finish answer)))))

(defun emacs-mobile-bridge--finish (proc token reply)
  "Send REPLY only for the active TOKEN on PROC."
  (when (and (process-live-p proc) (eq (process-get proc :bridge-busy) token))
    (process-put proc :bridge-cleanup nil)
    (process-put proc :bridge-busy 'writing)
    (condition-case err
        (let* ((options (process-get proc :bridge-options))
               (headers (plist-get options :headers))
               (keep (car token)))
          (emacs-mobile-bridge-respond proc reply keep
                                       (and headers (funcall headers))
                                       (plist-get options :idle))
          (when (and keep (process-live-p proc))
            (process-put proc :bridge-busy nil)
            (emacs-mobile-bridge--arm proc)
            (when (> (buffer-size (process-get proc :bridge-input)) 0)
              (run-at-time 0 nil #'emacs-mobile-bridge--drain proc))))
      (error (emacs-mobile-bridge--failed proc err)))))

(defun emacs-mobile-bridge--drain (proc)
  "Drain pipelined requests from PROC without recursive dispatch."
  (when (process-live-p proc)
    (emacs-mobile-bridge--serve proc)))

(defun emacs-mobile-bridge-parse (input &optional limit)
  "Parse the first HTTP request in binary INPUT, up to LIMIT bytes.
Return nil for an incomplete request.  Signal an error on malformed
framing.  The plist holds :method, :path, :query, lowercase :headers,
UTF-8 :body, :length in bytes and :keep-alive."
  (let ((frame (emacs-mobile-bridge--frame input limit)))
    (when (and frame (>= (length input) (plist-get frame :length)))
      (plist-put frame :body (decode-coding-string
                              (substring input (plist-get frame :start)
                                         (plist-get frame :length))
                              'utf-8-unix)))))

(defun emacs-mobile-bridge--frame (input limit)
  "Read the request header in INPUT and check its declared size against LIMIT."
  (let ((end (string-search "\r\n\r\n" input)))
    (when (if end (> end 16384) (>= (length input) 16388))
      (signal 'emacs-mobile-bridge-invalid '("Request header too long")))
    (when end
      (let* ((lines (split-string (substring input 0 end) "\r\n"))
             (parts (split-string (car lines) " "))
             (version (nth 2 parts))
             (target (nth 1 parts))
             (headers (emacs-mobile-bridge--headers (cdr lines)))
             (length-field (or (cdr (assoc "content-length" headers)) "0"))
             (start (+ 4 end))
             (size (+ start (string-to-number length-field))))
        (unless (and (= (length parts) 3)
                     (member version '("HTTP/1.0" "HTTP/1.1"))
                     (string-match-p "\\`[A-Z]+\\'" (car parts))
                     (string-match-p "\\`/[^[:cntrl:] ]*\\'" target)
                     (not (assoc "transfer-encoding" headers))
                     (string-match-p "\\`[0-9]+\\'" length-field)
                     (<= size (or limit 65536)))
          (signal 'emacs-mobile-bridge-invalid '("Invalid or oversized request")))
        (let* ((query (string-search "?" target))
                 (connection (downcase (or (cdr (assoc "connection" headers)) ""))))
            (list :method (car parts) :path (substring target 0 query)
                  :query (and query (url-parse-query-string (substring target (1+ query))))
                  :headers headers
                  :start start
                  :length size
                  :keep-alive (and (not (string-match-p "\\bclose\\b" connection))
                                   (or (equal version "HTTP/1.1")
                                       (string-match-p "\\bkeep-alive\\b" connection)))))))))

(defun emacs-mobile-bridge--headers (lines)
  "Parse LINES into an alist, refusing ambiguous header fields."
  (let (headers)
    (dolist (line lines headers)
      (unless (string-match "\\`\\([a-zA-Z0-9_-]+\\):[ \t]*\\([^\r\n\0]*\\)\\'" line)
        (signal 'emacs-mobile-bridge-invalid '("Malformed header")))
      (let ((name (downcase (match-string 1 line)))
            (value (string-trim (match-string 2 line))))
        (when (assoc name headers)
          (signal 'emacs-mobile-bridge-invalid '("Repeated header")))
        (push (cons name value) headers)))))

(defun emacs-mobile-bridge-respond (proc response &optional keep headers idle)
  "Send RESPONSE over PROC with additional HEADERS.
If KEEP, advertise IDLE seconds of connection reuse.  A client may have
disconnected while the service was preparing its response."
  (pcase-let* ((`(,status ,type ,body . ,rest) response)
               (bytes (encode-coding-string body 'utf-8-unix))
               (extra (append headers (car rest))))
    (when (string-match-p "[\r\n]" (concat status type))
      (error "Invalid response"))
    (condition-case err
        (progn
          (process-send-string
           proc (concat "HTTP/1.1 " status "\r\nContent-Type: " type
                        "\r\nContent-Length: " (number-to-string (length bytes))
                        "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
                        (mapconcat #'emacs-mobile-bridge--header extra "")
                        (if keep
                            (format "Connection: keep-alive\r\nKeep-Alive: timeout=%d\r\n\r\n"
                                    (or idle 60))
                          "Connection: close\r\n\r\n")
                        bytes))
          (unless keep (process-send-eof proc)))
      (error (when (process-live-p proc)
               (signal (car err) (cdr err)))))))

(defun emacs-mobile-bridge--header (pair)
  "Format a response header PAIR without allowing new lines."
  (let ((key (car pair)) (value (cdr pair)))
    (unless (and (string-match-p "\\`[a-zA-Z0-9-]+\\'" key)
                 (not (member (downcase key) '("content-length" "transfer-encoding" "connection")))
                 (string-match-p "\\`[ -~]*\\'" value))
      (error "Invalid response header"))
    (concat key ": " value "\r\n")))

(defun emacs-mobile-bridge-version (api page)
  "Return a short stamp for the loaded API string and current PAGE text."
  (substring (secure-hash 'sha256 (concat api "\0" page)) 0 24))

(provide 'emacs-mobile-bridge)
;;; emacs-mobile-bridge.el ends here
