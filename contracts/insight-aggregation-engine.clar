;; Insight Aggregation Engine
;; Aggregate market insights and intelligence from multiple sources, analyze industry trends,
;; generate actionable reports, validate data quality, and distribute valuable intelligence

(define-constant ERR-NOT-AUTHORIZED (err u200))
(define-constant ERR-SOURCE-NOT-FOUND (err u201))
(define-constant ERR-INSIGHT-NOT-FOUND (err u202))
(define-constant ERR-INVALID-PARAM (err u203))

(define-data-var owner principal tx-sender)

;; Counters
(define-data-var source-counter uint u0)
(define-data-var insight-counter uint u0)
(define-data-var report-counter uint u0)

;; Data sources (registered publishers)
(define-map data-sources
  { id: uint }
  {
    publisher: principal,
    name: (string-ascii 120),
    category: (string-ascii 60),
    quality-score: uint,
    rate-limit: uint,
    active: bool,
    registered-at: uint
  }
)

;; Raw insights
(define-map insights
  { id: uint }
  {
    source-id: uint,
    topic: (string-ascii 120),
    content-hash: (buff 32),
    tags: (list 10 (string-ascii 40)),
    confidence: uint,
    quality-weight: uint,
    submitted-at: uint
  }
)

;; Aggregated reports
(define-map reports
  { id: uint }
  {
    title: (string-ascii 150),
    topics: (list 10 (string-ascii 120)),
    insight-ids: (list 50 uint),
    composite-score: uint,
    created-by: principal,
    created-at: uint,
    distribution-level: (string-ascii 20) ;; public|internal|premium
  }
)

;; Register a data source
(define-public (register-source (name (string-ascii 120)) (category (string-ascii 60)) (rate-limit uint))
  (begin
    (asserts! (> (len name) u0) ERR-INVALID-PARAM)
    (let ((id (+ (var-get source-counter) u1)))
      (map-set data-sources { id: id }
        {
          publisher: tx-sender,
          name: name,
          category: category,
          quality-score: u80,
          rate-limit: rate-limit,
          active: true,
          registered-at: stacks-block-height
        }
      )
      (var-set source-counter id)
      (ok id)
    )
  )
)

;; Submit an insight
(define-public (submit-insight (source-id uint) (topic (string-ascii 120)) (content-hash (buff 32)) (tags (list 10 (string-ascii 40))) (confidence uint))
  (let ((src (unwrap! (map-get? data-sources { id: source-id }) ERR-SOURCE-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get publisher src)) ERR-NOT-AUTHORIZED)
    (asserts! (<= confidence u100) ERR-INVALID-PARAM)
    (let ((id (+ (var-get insight-counter) u1)))
      (map-set insights { id: id }
        {
          source-id: source-id,
          topic: topic,
          content-hash: content-hash,
          tags: tags,
          confidence: confidence,
          quality-weight: (get quality-score src),
          submitted-at: stacks-block-height
        }
      )
      (var-set insight-counter id)
      (ok id)
    )
  )
)

;; Build report by aggregating insights
(define-public (build-report (title (string-ascii 150)) (topics (list 10 (string-ascii 120))) (insight-ids (list 50 uint)) (distribution (string-ascii 20)))
  (let ((comp-score (calc-composite-score insight-ids)))
    (let ((id (+ (var-get report-counter) u1)))
      (map-set reports { id: id }
        {
          title: title,
          topics: topics,
          insight-ids: insight-ids,
          composite-score: comp-score,
          created-by: tx-sender,
          created-at: stacks-block-height,
          distribution-level: distribution
        }
      )
      (var-set report-counter id)
      (ok id)
    )
  )
)

;; Private: compute composite score from insights
(define-private (safe-add (a uint) (b uint)) (+ a b))

(define-private (score-of (iid uint))
  (let ((ins (map-get? insights { id: iid })))
    (match ins v (if (< (get confidence v) (get quality-weight v)) (get confidence v) (get quality-weight v)) u0)
  )
)

(define-private (calc-composite-score (ids (list 50 uint)))
  (let (
    (n (len ids))
    (s0 (if (> (len ids) u0) (match (element-at ids u0) some-val (score-of some-val) u0) u0))
    (s1 (if (> (len ids) u1) (match (element-at ids u1) some-val (score-of some-val) u0) u0))
    (s2 (if (> (len ids) u2) (match (element-at ids u2) some-val (score-of some-val) u0) u0))
  )
    (if (is-eq n u0)
      u0
      (/ (+ s0 s1 s2) (if (> n u3) u3 n))
    )
  )
)

;; Read-only
(define-read-only (get-source (id uint)) (map-get? data-sources { id: id }))
(define-read-only (get-insight (id uint)) (map-get? insights { id: id }))
(define-read-only (get-report (id uint)) (map-get? reports { id: id }))
(define-read-only (counters) { sources: (var-get source-counter), insights: (var-get insight-counter), reports: (var-get report-counter) })
