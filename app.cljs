;; TOTP Authenticator - Squint ClojureScript
(require '["https://unpkg.com/reagami@0.1.37/reagami.mjs" :as rg])
(require '["https://unpkg.com/dexie@3.2.4/dist/dexie.mjs" :as Dexie])


;; ── Base32 Decode (RFC 4648) ────────────────────────────────
(defn base32-decode [s]
  (let [alphabet "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        s (js/String.prototype.toUpperCase.call s)
        pad-count (count (re-find #"[=]+$" s))
        chars-to-decode (- (count s) pad-count)
        result (loop [i 0
                      buffer 0
                      bits-in-buffer 0
                      bytes []]
                 (if (>= i chars-to-decode)
                   (js/Uint8Array. (into-array bytes))
                   (let [c (.charAt s i)
                         bits (.indexOf alphabet c)]
                     (if (neg? bits)
                       (js/Uint8Array. (into-array bytes))
                       (let [buffer' (+ (bit-shift-left buffer 5) bits)
                             bits-in-buffer' (+ bits-in-buffer 5)]
                         (if (>= bits-in-buffer' 8)
                           (let [new-bits (- bits-in-buffer' 8)
                                 byte-val (bit-shift-right buffer' new-bits)
                                 new-buffer (bit-and buffer' (dec (bit-shift-left 1 new-bits)))]
                             (recur (inc i) new-buffer new-bits (conj bytes byte-val)))
                           (recur (inc i) buffer' bits-in-buffer' bytes)))))))]
    result))

;; ── Counter to Bytes ─────────────────────────────────────────
(defn counter->bytes [counter]
  (js/Uint8Array.
    #js[(bit-and (js/Math.floor (/ counter 72057594037927936)) 0xFF)
        (bit-and (js/Math.floor (/ counter 281474976710656)) 0xFF)
        (bit-and (js/Math.floor (/ counter 1099511627776)) 0xFF)
        (bit-and (js/Math.floor (/ counter 4294967296)) 0xFF)
        (bit-and (bit-shift-right counter 24) 0xFF)
        (bit-and (bit-shift-right counter 16) 0xFF)
        (bit-and (bit-shift-right counter 8) 0xFF)
        (bit-and counter 0xFF)]))

;; ── HMAC-SHA1 (Web Crypto API) ───────────────────────────────
(defn hmac-sha1 [key-bytes data-bytes]
  (let [crypto js/window.crypto.subtle]
    (-> (.importKey crypto "raw" key-bytes #js{:name "HMAC" :hash "SHA-1"} false #js["sign"])
        (.then (fn [key]
                 (.sign crypto "HMAC" key data-bytes)))
        (.then (fn [sig] (js/Uint8Array. sig))))))

;; ── HOTP (RFC 4226) ──────────────────────────────────────────
(defn hotp [key-bytes counter digits]
  (let [counter-bytes (counter->bytes counter)]
    (-> (hmac-sha1 key-bytes counter-bytes)
        (.then (fn [sig]
                 (let [offset (bit-and (aget sig 19) 0x0F)
                       binary (bit-or (bit-shift-left (aget sig offset) 24)
                                      (bit-shift-left (aget sig (+ offset 1)) 16)
                                      (bit-shift-left (aget sig (+ offset 2)) 8)
                                      (aget sig (+ offset 3)))
                       binary' (bit-and binary 0x7FFFFFFF)
                       otp (mod binary' (js/Math.pow 10 digits))]
                   (let [otp-str (.toString otp)]
                     (if (< (count otp-str) digits)
                       (str (apply str (repeat (- digits (count otp-str)) "0")) otp-str)
                       otp-str))))))))

;; ── TOTP (RFC 6238) ──────────────────────────────────────────
(defn totp [secret-b32 digits period]
  (let [now-ms (js/Date.now)
        now-sec (js/Math.floor (/ now-ms 1000))
        counter (js/Math.floor (/ now-sec period))
        remaining (- period (mod now-sec period))
        key-bytes (base32-decode secret-b32)]
    (-> (hotp key-bytes counter digits)
        (.then (fn [code] {:code code :remaining remaining :counter counter})))))


;; ── App State ───────────────────────────────────────────────
(defonce app-state (atom {:accounts [] :show-form false :copy-feedback nil}))

;; ── Database ────────────────────────────────────────────────
(when js/window.db (.close js/window.db))
(defonce db (new js/Dexie "totp_app"))
(.version (.-stores db) #js {:accounts "++id, name, secret"})

;; ── Render ──────────────────────────────────────────────────
(defn render-app []
  (.render rg (js/document.getElementById "app")
    [:div {:style "max-width:420px; margin:0 auto; padding:16px; font-family:sans-serif;"}
     [:h1 {:style "color:white; text-align:center; font-size:24px; margin-bottom:20px;"} "Authenticator"]]))
(defonce _watcher (add-watch app-state :render (fn [_ _ _ _] (render-app))))
(render-app)
