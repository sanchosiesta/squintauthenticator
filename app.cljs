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
  (let [high (js/Math.floor (/ counter 4294967296))
        low (bit-and counter 0xFFFFFFFF)]
    (js/Uint8Array.
      #js[(bit-and (bit-shift-right high 24) 0xFF)
          (bit-and (bit-shift-right high 16) 0xFF)
          (bit-and (bit-shift-right high 8) 0xFF)
          (bit-and high 0xFF)
          (bit-and (bit-shift-right low 24) 0xFF)
          (bit-and (bit-shift-right low 16) 0xFF)
          (bit-and (bit-shift-right low 8) 0xFF)
          (bit-and low 0xFF)])))

;; ── HMAC-SHA1 (Web Crypto API) ───────────────────────────────
(defn hmac-sha1 [key-bytes data-bytes]
  (let [crypto (.-subtle js/window.crypto)]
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


;; ── Validation ──────────────────────────────────────────────
(defn valid-base32? [s]
  (boolean (re-matches #"^[A-Za-z2-7]+=*$" s)))

;; ── App State ───────────────────────────────────────────────
(defonce app-state (atom {:accounts [] :show-form false :copy-feedback nil :error-msg nil :codes {}}))

;; ── Database ────────────────────────────────────────────────
(when js/window.db (.close js/window.db))
(defonce db (new (.-default Dexie) "totp_app"))
(.stores (.version db 1) #js {:accounts "++id, name, secret"})

(defn load-accounts []
  (-> (.open db)
      (.then (fn [_] (.toArray (.-accounts db))))
      (.then (fn [accts]
               (swap! app-state assoc :accounts (vec accts))
               (refresh-codes)
               accts))))

(defn add-account [name secret]
  (-> (.put (.-accounts db) #js{:name name :secret secret})
      (.then (fn [id]
               (swap! app-state update :accounts conj {:id id :name name :secret secret})
               (swap! app-state assoc :show-form false :error-msg nil)
               (refresh-codes)
               id))))

(defn delete-account [id]
  (-> (.delete (.-accounts db) id)
      (.then (fn []
               (swap! app-state update :accounts (fn [accts] (vec (remove #(= (:id %) id) accts))))
               (swap! app-state update :codes dissoc id)
               (refresh-codes)))))

;; ── SVG Ring Component ──────────────────────────────────────
(defn svg-ring [remaining]
  (let [r 22
        period 30
        circumference (* 2 js/Math.PI r)
        progress (/ remaining period)
        dashoffset (* circumference (- 1 progress))]
    [:svg {:width 56 :height 56 :viewBox "0 0 56 56"}
     [:circle {:cx 28 :cy 28 :r r :fill "none" :stroke "#333" :stroke-width 4}]
     [:circle {:cx 28 :cy 28 :r r :fill "none" :stroke "#e94560" :stroke-width 4
               :stroke-dasharray circumference
               :stroke-dashoffset dashoffset
               :transform "rotate(-90 28 28)"
               :style "transition: stroke-dashoffset 0.3s linear"}]
     [:text {:x 28 :y 28 :text-anchor "middle" :dominant-baseline "central"
             :fill "white" :font-size "14px" :font-family "sans-serif"}
      (str remaining)]]))

;; ── Timer / Code Refresh ────────────────────────────────────
(defn refresh-codes []
  (doseq [account (:accounts @app-state)]
    (let [secret (:secret account)
          id (:id account)]
      (-> (totp secret 6 30)
          (.then (fn [result] (swap! app-state assoc-in [:codes id] result)))))))

(defonce timer-id (atom nil))

(defn start-timer []
  (when @timer-id (js/clearInterval @timer-id))
  (reset! timer-id
    (js/setInterval
      (fn []
        (let [now-sec (js/Math.floor (/ (js/Date.now) 1000))
              remaining (- 30 (mod now-sec 30))]
          ;; Update remaining for all codes
          (swap! app-state update :codes
                 (fn [codes]
                   (reduce-kv (fn [m k v]
                                (assoc m k (assoc v :remaining remaining)))
                              {} codes)))
          ;; Only recalc HOTP at new periods
          (when (zero? (mod now-sec 30))
            (refresh-codes))))
      1000)))

;; ── Render ──────────────────────────────────────────────────
(defn render-app []
  (let [{:keys [accounts show-form copy-feedback error-msg codes]} @app-state]
    (.render rg (js/document.getElementById "app")
      [:div {:style "max-width:420px; margin:0 auto; padding:16px; font-family:sans-serif; background:#1a1a2e; min-height:100vh;"}
       [:h1 {:style "color:white; text-align:center; font-size:24px; margin-bottom:20px; padding-top:20px;"} "Authenticator"]

       ;; Empty state
       (when (empty? accounts)
         [:div {:style "text-align:center; color:#888; padding:40px 0; font-size:15px;"}
          "No accounts. Add one with the + button."])

       ;; Account cards
       (into [:div]
         (mapv (fn [account]
                 (let [id (:id account)
                       code-data (get codes id)
                       code (:code code-data)
                       rem (or (:remaining code-data) 30)]
                   [:div {:key id
                          :style "background:#16213e; border-radius:12px; padding:16px; margin-bottom:12px; display:flex; align-items:center; box-shadow:0 4px 16px rgba(0,0,0,0.3);"}
                    [:div {:style "flex:1;"}
                     [:div {:style "color:white; font-weight:bold; font-size:16px; margin-bottom:4px;"} (:name account)]
                     [:div {:style "color:#e94560; font-family:monospace; font-size:32px; cursor:pointer; user-select:none;"
                            :onclick (fn [e]
                                      (when code
                                        (js/navigator.clipboard.writeText code)
                                        (swap! app-state assoc :copy-feedback id)
                                        (js/setTimeout #(swap! app-state assoc :copy-feedback nil) 1500)))}
                      (or code "------")
                      (when (= copy-feedback id)
                        [:span {:style "font-size:12px; color:#4caf50; margin-left:8px; font-family:sans-serif;"} "Copied!"])]]
                    [:div {:style "display:flex; align-items:center; gap:8px;"}
                     (svg-ring rem)
                     [:button {:style "background:none; border:none; color:#e94560; font-size:20px; cursor:pointer; padding:4px 8px; border-radius:4px;"
                               :onclick (fn [e] (delete-account id))}
                      "×"]]]))
               accounts))

       ;; Add form
       (if show-form
         [:div {:style "background:#16213e; border-radius:12px; padding:16px; margin-top:12px;"}
          [:input {:type "text" :placeholder "Account name"
                   :style "display:block; width:100%; padding:10px; border-radius:8px; border:none; margin-bottom:8px; background:#1a1a2e; color:white; box-sizing:border-box; outline:none;"
                   :id "account-name-input"}]
          [:input {:type "text" :placeholder "Secret key (base32)"
                   :style "display:block; width:100%; padding:10px; border-radius:8px; border:none; margin-bottom:8px; background:#1a1a2e; color:white; box-sizing:border-box; outline:none;"
                   :id "account-secret-input"}]
          (when error-msg
            [:div {:style "color:#e94560; font-size:13px; margin-bottom:8px;"} error-msg])
          [:div {:style "display:flex; gap:8px;"}
           [:button {:style "flex:1; padding:10px; border:none; border-radius:8px; background:#e94560; color:white; cursor:pointer; font-weight:bold;"
                     :onclick (fn [e]
                               (let [name (.-value (js/document.getElementById "account-name-input"))
                                     secret (js/String.prototype.toUpperCase.call (.-value (js/document.getElementById "account-secret-input")))]
                                 (if (and (not-empty name) (not-empty secret) (valid-base32? secret))
                                   (add-account name secret)
                                   (swap! app-state assoc :error-msg "Invalid name or secret. Secret must be valid base32."))))}
            "Add"]
           [:button {:style "flex:1; padding:10px; border:1px solid #333; border-radius:8px; background:transparent; color:#888; cursor:pointer;"
                     :onclick (fn [e] (swap! app-state assoc :show-form false :error-msg nil))}
            "Cancel"]]]
         [:button {:style "display:block; width:100%; padding:14px; border:2px dashed #333; border-radius:12px; background:transparent; color:#e94560; cursor:pointer; font-size:24px; margin-top:12px;"
                   :onclick (fn [e] (swap! app-state assoc :show-form true :error-msg nil))}
          "+"])])))

(defonce _watcher (add-watch app-state :render (fn [_ _ _ _] (render-app))))
(render-app)

;; ── Bootstrap ───────────────────────────────────────────────
(load-accounts)
(start-timer)
