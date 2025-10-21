;; AML Compliance Contract
;; Provides transaction monitoring, risk scoring, and compliance management

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-not-authorized (err u100))
(define-constant err-already-flagged (err u101))
(define-constant err-not-found (err u102))
(define-constant high-risk-threshold u80)

;; Data Variables
(define-data-var compliance-officer principal tx-sender)

;; Data Maps
(define-map customer-risk-scores principal uint)
(define-map flagged-transactions {tx-id: uint} {customer: principal, amount: uint, risk-score: uint, flagged-at: uint})
(define-map suspicious-activities principal {total-flagged: uint, last-review: uint, status: (string-ascii 20)})
(define-data-var next-tx-id uint u1)

;; Read-only functions
(define-read-only (get-customer-risk-score (customer principal))
  (default-to u0 (map-get? customer-risk-scores customer))
)

(define-read-only (get-flagged-transaction (tx-id uint))
  (map-get? flagged-transactions {tx-id: tx-id})
)

(define-read-only (get-customer-activity (customer principal))
  (map-get? suspicious-activities customer)
)

(define-read-only (is-high-risk (customer principal))
  (>= (get-customer-risk-score customer) high-risk-threshold)
)

;; Private functions
(define-private (is-authorized)
  (or (is-eq tx-sender contract-owner)
      (is-eq tx-sender (var-get compliance-officer)))
)

(define-private (calculate-risk-score (amount uint) (customer principal))
  (let ((base-score (if (> amount u10000) u60 u20))
        (history-score (default-to u0 (get total-flagged (map-get? suspicious-activities customer)))))
    (+ base-score (* history-score u10))
  )
)

;; Public functions
(define-public (set-compliance-officer (new-officer principal))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-not-authorized)
    (var-set compliance-officer new-officer)
    (ok true)
  )
)

(define-public (update-customer-risk-score (customer principal) (score uint))
  (begin
    (asserts! (is-authorized) err-not-authorized)
    (map-set customer-risk-scores customer score)
    (ok true)
  )
)

(define-public (flag-transaction (customer principal) (amount uint))
  (let ((tx-id (var-get next-tx-id))
        (risk-score (calculate-risk-score amount customer))
        (current-activity (default-to {total-flagged: u0, last-review: u0, status: "active"} 
                                     (map-get? suspicious-activities customer))))
    (asserts! (is-authorized) err-not-authorized)
    (map-set flagged-transactions 
             {tx-id: tx-id} 
             {customer: customer, amount: amount, risk-score: risk-score, flagged-at: stacks-block-height})
    (map-set suspicious-activities 
             customer 
             {total-flagged: (+ (get total-flagged current-activity) u1), 
              last-review: stacks-block-height, 
              status: "under-review"})
    (var-set next-tx-id (+ tx-id u1))
    (ok tx-id)
  )
)

(define-public (clear-customer-flags (customer principal))
  (begin
    (asserts! (is-authorized) err-not-authorized)
    (map-delete suspicious-activities customer)
    (map-delete customer-risk-scores customer)
    (ok true)
  )
)

(define-public (monitor-transaction (customer principal) (amount uint))
  (let ((risk-score (calculate-risk-score amount customer)))
    (if (>= risk-score high-risk-threshold)
        (flag-transaction customer amount)
        (ok u0)
    )
  )
)

