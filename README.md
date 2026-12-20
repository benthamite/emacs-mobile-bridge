# `emacs-mobile-bridge` — Serve private phone interfaces from Emacs

If two packages expose their own phone interfaces, you should be able to restart one while the other waits for a notification. This library gives each package a separate listener and manages the connections that belong to it.

It handles fragmented requests, connection reuse, delayed replies and cleanup when a client leaves. It also includes [WebView settings and origin checks](android/src/net/stafforini/mobilebridge/MobileView.java) for Android. Each package decides which clients to admit, what to serve and which operations require confirmation.

## Installation

Requires Emacs 29.1 or later. With Elpaca, put this before any package that depends on it.

```emacs-lisp
(use-package emacs-mobile-bridge
  :ensure (:host github :repo "benthamite/emacs-mobile-bridge")
  :defer t)
```

Alternatively, with Emacs 30 or later and the built-in package manager you can use the following recipe.

```emacs-lisp
(use-package emacs-mobile-bridge
  :vc (:url "https://github.com/benthamite/emacs-mobile-bridge" :rev :newest)
  :defer t)
```

## Quick start

Loading the library starts no listener. This example serves a fixed reply on loopback. Evaluate the last form when you want to stop it.

```emacs-lisp
(require 'emacs-mobile-bridge)
(setq my-example
      (emacs-mobile-bridge-start
       "example" t (lambda (peer) (equal (seq-take peer 4) [127 0 0 1]))
       (lambda (_request) '("200 OK" "text/plain" "Hello"))))
(process-contact my-example :service)
(emacs-mobile-bridge-stop my-example)
```

Keep private data behind authenticated HTTPS. A local client can reach a loopback listener. Check the host, origin and permissions in the handler before returning data or changing state.

## Documentation

The [manual](https://stafforini.com/notes/emacs-mobile-bridge/) describes request fields, limits, asynchronous handlers and Android integration. It is also available [in Org](README.org) and in Info after installation.

## Tests and license

Run `test/run-tests.sh` with Emacs on the path. The tests use temporary loopback listeners.

[GNU General Public License, version 3 or later](COPYING.txt).
