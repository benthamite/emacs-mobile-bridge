;;; emacs-mobile-bridge-test.el --- Transport tests -*- lexical-binding: t -*-

(require 'ert)
(require 'emacs-mobile-bridge)

(ert-deftest emacs-mobile-bridge-framing ()
  (should-not (plist-get (emacs-mobile-bridge-parse "GET / HTTP/1.1\r\nHost: example\r\n\r\n")
                         :query))
  (let* ((data (encode-coding-string "POST /x?a=b HTTP/1.1\r\nContent-Length: 2\r\n\r\ná"
                                    'utf-8-unix))
         (request (emacs-mobile-bridge-parse (concat data "GET /"))))
    (should-not (emacs-mobile-bridge-parse (substring data 0 -1)))
    (should (equal (plist-get request :body) "á"))
    (should (= (plist-get request :length) (length data)))
    (should (plist-get request :keep-alive))
    (should (equal (plist-get request :query) '(("a" "b"))))
    (should-error (emacs-mobile-bridge-parse data 8))))

(ert-deftest emacs-mobile-bridge-invalid ()
  (dolist (header '("Host: a\r\nHost: b" "Content-Length: -1" "Content-Length: 2x"
                    "Transfer-Encoding: chunked" " Host: a" "X: a\r\n broken"))
    (should-error (emacs-mobile-bridge-parse
                   (concat "GET / HTTP/1.1\r\n" header "\r\n\r\n"))))
  (should-error (emacs-mobile-bridge-parse (make-string 16388 ?a)))
  (let* ((start "GET / HTTP/1.1\r\nX: ")
         (text (concat start (make-string (- 16384 (length start)) ?a) "\r\n\r")))
    (should-not (emacs-mobile-bridge-parse text))
    (should (emacs-mobile-bridge-parse (concat text "\n"))))
  (should-error (emacs-mobile-bridge--header '("Extra" . "bad\nname"))))

(defun emacs-mobile-bridge-test--client (server filter)
  "Open a client of SERVER using FILTER."
  (make-network-process :name "test-client" :host "127.0.0.1" :noquery t
                        :service (process-contact server :service)
                        :coding 'binary :filter filter))

(defmacro emacs-mobile-bridge-test--until (condition)
  "Wait briefly for CONDITION."
  `(with-timeout (3 (ert-fail ',condition))
     (while (not ,condition) (accept-process-output nil 0.02))))

(ert-deftest emacs-mobile-bridge-isolated-servers ()
  (let* ((data "") (other "") reply
         (a (emacs-mobile-bridge-start "one" t #'identity
              (lambda (req)
                (if (equal (plist-get req :path) "/wait")
                    (list :defer (lambda (finish) (setq reply finish)))
                  '("200 OK" "text/plain" "second")))))
         (b (emacs-mobile-bridge-start "two" t #'identity
              (lambda (_) '("200 OK" "text/plain" "another"))))
         (c (emacs-mobile-bridge-test--client a (lambda (_ s) (setq data (concat data s)))))
         (d (emacs-mobile-bridge-test--client b (lambda (_ s) (setq other (concat other s))))))
    (unwind-protect
        (progn
          (process-send-string c "GET /wait HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n\r\n")
          (process-send-string d "GET / HTTP/1.1\r\n\r\n")
          (emacs-mobile-bridge-test--until (and reply (string-suffix-p "another" other)))
          (emacs-mobile-bridge-stop b)
          (emacs-mobile-bridge-test--until (not (process-live-p d)))
          (should (string-empty-p data))
          (funcall reply '("200 OK" "text/plain" "first"))
          (funcall reply '("200 OK" "text/plain" "extra"))
          (emacs-mobile-bridge-test--until (string-suffix-p "second" data))
          (should (string-match-p "firstHTTP" data))
          (should-not (string-search "extra" data))
          (should (string-search "Cache-Control: no-store" data))
          (emacs-mobile-bridge-stop a)
          (emacs-mobile-bridge-test--until (not (process-live-p c))))
      (mapc #'emacs-mobile-bridge-stop (list a b))
      (mapc #'delete-process (list c d)))))

(ert-deftest emacs-mobile-bridge-denied-peer ()
  (let* (seen
         (s (emacs-mobile-bridge-start "closed" t #'ignore (lambda (_) (setq seen t))))
         (c (emacs-mobile-bridge-test--client s #'ignore)))
    (unwind-protect
        (progn
          (process-send-string c "GET / HTTP/1.1\r\n\r\n")
          (emacs-mobile-bridge-test--until (not (process-live-p c)))
          (should-not seen))
      (emacs-mobile-bridge-stop s)
      (delete-process c))))

(ert-deftest emacs-mobile-bridge-abandoned-upload ()
  (let* (cancelled size
         (s (emacs-mobile-bridge-start "upload" t #'identity
              (lambda (req)
                (setq size (length (plist-get req :body)))
                (list :defer (lambda (_) (list :cancel (lambda () (setq cancelled t))))))
              :limit 200000))
         (c (emacs-mobile-bridge-test--client s #'ignore)))
    (unwind-protect
        (progn
          (process-send-string c "POST / HTTP/1.1\r\nContent-Length: 131072\r\n\r\n")
          (dotimes (_ 32) (process-send-string c (make-string 4096 ?a)))
          (emacs-mobile-bridge-test--until size)
          (should (= size 131072))
          (delete-process c)
          (emacs-mobile-bridge-test--until cancelled))
      (emacs-mobile-bridge-stop s)
      (delete-process c))))

(ert-deftest emacs-mobile-bridge-version-includes-both ()
  (let ((stamp (emacs-mobile-bridge-version "v1" "page")))
    (should-not (equal stamp (emacs-mobile-bridge-version "v2" "page")))
    (should-not (equal stamp (emacs-mobile-bridge-version "v1" "updated")))))

;;; emacs-mobile-bridge-test.el ends here
