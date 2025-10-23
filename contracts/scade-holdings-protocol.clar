;; scade-holdings
;; ========================================
;; ERROR DEFINITIONS AND RESPONSE CODES
;; ========================================

(define-constant ERR_ITEM_ABSENT (err u301))
(define-constant ERR_ITEM_EXISTS (err u302))
(define-constant ERR_LABEL_FAILED (err u303))
(define-constant ERR_PARAM_BREACH (err u304))
(define-constant ERR_AUTH_FAILURE (err u305))
(define-constant ERR_ZONE_INVALID (err u306))
(define-constant ERR_OP_FORBIDDEN (err u307))
(define-constant ERR_PEEK_BLOCKED (err u308))
(define-constant ERR_TOKEN_BREACH (err u309))
(define-constant ERR_ADDR_INVALID (err u310))
(define-constant ERR_LIST_EXISTS (err u311))
(define-constant ERR_LIST_ABSENT (err u312))

;; ========================================
;; AUTHORITY CONFIGURATION
;; ========================================

(define-constant PROTOCOL_ADMIN tx-sender)

;; ========================================
;; PROTOCOL COUNTERS
;; ========================================

(define-data-var total-items-logged uint u0)

;; ========================================
;; HELPER VALIDATION ROUTINES
;; ========================================

(define-private (addr-valid-check (target principal))
  (not (is-eq target 'ST000000000000000000002AMW42H))
)

(define-private (single-tag-valid (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (tag-batch-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter single-tag-valid tags)) (len tags))
  )
)

(define-private (item-present (idx uint))
  (is-some (map-get? archive-main-storage { item-id: idx }))
)

(define-private (owns-item (idx uint) (actor principal))
  (match (map-get? archive-main-storage { item-id: idx })
    rec (is-eq (get holder rec) actor)
    false
  )
)

(define-private (can-view-item (idx uint) (actor principal))
  (match (map-get? peek-permissions { item-id: idx, accessor: actor })
    perm (get allowed perm)
    false
  )
)

(define-private (in-watchlist (idx uint) (watcher principal))
  (is-some (map-get? watchlist-records { watcher: watcher, watched-item: idx }))
)

;; ========================================
;; CORE STORAGE STRUCTURES
;; ========================================

(define-map archive-main-storage
  { item-id: uint }
  {
    title: (string-ascii 64),
    holder: principal,
    mass: uint,
    genesis-height: uint,
    region: (string-ascii 32),
    memo: (string-ascii 128),
    categories: (list 10 (string-ascii 32))
  }
)

(define-map watchlist-records
  { watcher: principal, watched-item: uint }
  {
    added-at: uint,
    updated-at: uint
  }
)

(define-map peek-permissions
  { item-id: uint, accessor: principal }
  { 
    allowed: bool,
    granter: principal,
    granted-height: uint
  }
)

;; ========================================
;; WISHLIST OPERATIONS
;; ========================================

(define-public (append-to-watchlist (idx uint))
  (let
    (
      (rec (unwrap! (map-get? archive-main-storage { item-id: idx }) ERR_ITEM_ABSENT))
    )
    (asserts! (item-present idx) ERR_ITEM_ABSENT)
    (asserts! (can-view-item idx tx-sender) ERR_PEEK_BLOCKED)
    (asserts! (not (in-watchlist idx tx-sender)) ERR_LIST_EXISTS)

    (map-insert watchlist-records
      { watcher: tx-sender, watched-item: idx }
      {
        added-at: block-height,
        updated-at: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-from-watchlist (idx uint))
  (let
    (
      (watch-rec (unwrap! (map-get? watchlist-records { watcher: tx-sender, watched-item: idx }) ERR_LIST_ABSENT))
    )
    (asserts! (in-watchlist idx tx-sender) ERR_LIST_ABSENT)

    (map-delete watchlist-records { watcher: tx-sender, watched-item: idx })
    (ok true)
  )
)

(define-read-only (watchlist-contains (idx uint) (watcher principal))
  (ok (in-watchlist idx watcher))
)

;; ========================================
;; QUERY FUNCTIONS
;; ========================================

(define-read-only (fetch-item-data (idx uint))
  (let
    (
      (rec (unwrap! (map-get? archive-main-storage { item-id: idx }) ERR_ITEM_ABSENT))
    )
    (asserts! (can-view-item idx tx-sender) ERR_PEEK_BLOCKED)
    (ok rec)
  )
)

(define-read-only (get-total-count)
  (ok (var-get total-items-logged))
)

(define-read-only (fetch-watchlist-entry (watcher principal) (idx uint))
  (ok (map-get? watchlist-records { watcher: watcher, watched-item: idx }))
)

(define-read-only (fetch-peek-rights (idx uint) (viewer principal))
  (ok (map-get? peek-permissions { item-id: idx, accessor: viewer }))
)

;; ========================================
;; PERMISSION VERIFICATION
;; ========================================

(define-read-only (confirm-view-access (idx uint) (viewer principal))
  (ok (can-view-item idx viewer))
)

;; ========================================
;; REGISTRATION WORKFLOW
;; ========================================

(define-public (log-new-item (name (string-ascii 64)) (mass uint) (zone (string-ascii 32)) 
                             (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get total-items-logged) u1))
    )
    (asserts! (> (len name) u0) ERR_LABEL_FAILED)
    (asserts! (< (len name) u65) ERR_LABEL_FAILED)
    (asserts! (> mass u0) ERR_PARAM_BREACH)
    (asserts! (< mass u1000000000) ERR_PARAM_BREACH)
    (asserts! (> (len zone) u0) ERR_ZONE_INVALID)
    (asserts! (< (len zone) u33) ERR_ZONE_INVALID)
    (asserts! (> (len description) u0) ERR_LABEL_FAILED)
    (asserts! (< (len description) u129) ERR_LABEL_FAILED)
    (asserts! (tag-batch-valid tags) ERR_LABEL_FAILED)

    (map-insert archive-main-storage
      { item-id: next-id }
      {
        title: name,
        holder: tx-sender,
        mass: mass,
        genesis-height: block-height,
        region: zone,
        memo: description,
        categories: tags
      }
    )

    (map-insert peek-permissions
      { item-id: next-id, accessor: tx-sender }
      { 
        allowed: true,
        granter: tx-sender,
        granted-height: block-height
      }
    )
    (var-set total-items-logged next-id)
    (ok next-id)
  )
)

;; ========================================
;; PERMISSION MANAGEMENT
;; ========================================

(define-public (enable-viewing (idx uint) (viewer principal))
  (let
    (
      (rec (unwrap! (map-get? archive-main-storage { item-id: idx }) ERR_ITEM_ABSENT))
    )
    (asserts! (item-present idx) ERR_ITEM_ABSENT)
    (asserts! (owns-item idx tx-sender) ERR_AUTH_FAILURE)
    (asserts! (not (is-eq viewer tx-sender)) ERR_TOKEN_BREACH)

    (map-set peek-permissions
      { item-id: idx, accessor: viewer }
      { 
        allowed: true,
        granter: tx-sender,
        granted-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (disable-viewing (idx uint) (viewer principal))
  (let
    (
      (rec (unwrap! (map-get? archive-main-storage { item-id: idx }) ERR_ITEM_ABSENT))
      (perm (unwrap! (map-get? peek-permissions { item-id: idx, accessor: viewer }) ERR_AUTH_FAILURE))
    )
    (asserts! (item-present idx) ERR_ITEM_ABSENT)
    (asserts! (owns-item idx tx-sender) ERR_AUTH_FAILURE)
    (asserts! (not (is-eq viewer tx-sender)) ERR_TOKEN_BREACH)

    (map-delete peek-permissions { item-id: idx, accessor: viewer })
    (if (in-watchlist idx viewer)
      (map-delete watchlist-records { watcher: viewer, watched-item: idx })
      true
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER
;; ========================================

(define-public (reassign-holder (idx uint) (recipient principal))
  (let
    (
      (rec (unwrap! (map-get? archive-main-storage { item-id: idx }) ERR_ITEM_ABSENT))
    )
    (asserts! (item-present idx) ERR_ITEM_ABSENT)
    (asserts! (owns-item idx tx-sender) ERR_AUTH_FAILURE)
    (asserts! (not (is-eq recipient tx-sender)) ERR_TOKEN_BREACH)
    (asserts! (addr-valid-check recipient) ERR_ADDR_INVALID)

    (map-set archive-main-storage
      { item-id: idx }
      (merge rec { holder: recipient })
    )

    (map-set peek-permissions
      { item-id: idx, accessor: recipient }
      {
        allowed: true,
        granter: tx-sender,
        granted-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; DATA MODIFICATION
;; ========================================

(define-public (update-item-metadata (idx uint) (name (string-ascii 64)) (mass uint) 
                                     (zone (string-ascii 32)) (description (string-ascii 128)) 
                                     (tags (list 10 (string-ascii 32))))
  (let
    (
      (rec (unwrap! (map-get? archive-main-storage { item-id: idx }) ERR_ITEM_ABSENT))
    )
    (asserts! (item-present idx) ERR_ITEM_ABSENT)
    (asserts! (is-eq (get holder rec) tx-sender) ERR_AUTH_FAILURE)
    (asserts! (> (len name) u0) ERR_LABEL_FAILED)
    (asserts! (< (len name) u65) ERR_LABEL_FAILED)
    (asserts! (> mass u0) ERR_PARAM_BREACH)
    (asserts! (< mass u1000000000) ERR_PARAM_BREACH)
    (asserts! (> (len zone) u0) ERR_ZONE_INVALID)
    (asserts! (< (len zone) u33) ERR_ZONE_INVALID)
    (asserts! (> (len description) u0) ERR_LABEL_FAILED)
    (asserts! (< (len description) u129) ERR_LABEL_FAILED)
    (asserts! (tag-batch-valid tags) ERR_LABEL_FAILED)

    (map-set archive-main-storage
      { item-id: idx }
      (merge rec { 
        title: name, 
        mass: mass, 
        region: zone, 
        memo: description, 
        categories: tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; ADVANCED AUTHENTICATION PROCEDURES
;; ========================================

(define-public (verify-multi-auth (idx uint) (code uint) (task (string-ascii 32)))
  (let
    (
      (rec (unwrap! (map-get? archive-main-storage { item-id: idx }) ERR_ITEM_ABSENT))
      (perm (unwrap! (map-get? peek-permissions { item-id: idx, accessor: tx-sender }) ERR_PEEK_BLOCKED))
      (computed-hash (+ idx block-height (get mass rec)))
    )
    (asserts! (item-present idx) ERR_ITEM_ABSENT)
    (asserts! (can-view-item idx tx-sender) ERR_PEEK_BLOCKED)
    (asserts! (> (len task) u0) ERR_LABEL_FAILED)
    (asserts! (< (len task) u33) ERR_LABEL_FAILED)
    (asserts! (> code u0) ERR_TOKEN_BREACH)

    (asserts! (is-eq (mod computed-hash u1000) (mod code u1000)) ERR_TOKEN_BREACH)

    (map-set peek-permissions
      { item-id: idx, accessor: tx-sender }
      (merge perm { granted-height: block-height })
    )

    (ok computed-hash)
  )
)

;; ========================================
;; AUDIT TRAIL GENERATION
;; ========================================

(define-public (record-interaction (idx uint) (action-type (string-ascii 32)) (details (string-ascii 96)))
  (let
    (
      (rec (unwrap! (map-get? archive-main-storage { item-id: idx }) ERR_ITEM_ABSENT))
    )
    (asserts! (item-present idx) ERR_ITEM_ABSENT)
    (asserts! (can-view-item idx tx-sender) ERR_PEEK_BLOCKED)
    (asserts! (> (len action-type) u0) ERR_LABEL_FAILED)
    (asserts! (< (len action-type) u33) ERR_LABEL_FAILED)
    (asserts! (> (len details) u0) ERR_LABEL_FAILED)
    (asserts! (< (len details) u97) ERR_LABEL_FAILED)

    (map-set peek-permissions
      { item-id: idx, accessor: tx-sender }
      { 
        allowed: true,
        granter: tx-sender,
        granted-height: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; INTEGRITY VALIDATION
;; ========================================

(define-public (run-integrity-check (idx uint))
  (let
    (
      (rec (unwrap! (map-get? archive-main-storage { item-id: idx }) ERR_ITEM_ABSENT))
      (holder-perm (map-get? peek-permissions { item-id: idx, accessor: (get holder rec) }))
    )
    (asserts! (item-present idx) ERR_ITEM_ABSENT)
    (asserts! (owns-item idx tx-sender) ERR_AUTH_FAILURE)

    (asserts! (is-some holder-perm) ERR_PEEK_BLOCKED)
    (asserts! (and (> (len (get title rec)) u0) (< (len (get title rec)) u65)) ERR_LABEL_FAILED)
    (asserts! (and (> (get mass rec) u0) (< (get mass rec) u1000000000)) ERR_PARAM_BREACH)
    (asserts! (and (> (len (get region rec)) u0) (< (len (get region rec)) u33)) ERR_ZONE_INVALID)
    (asserts! (and (> (len (get memo rec)) u0) (< (len (get memo rec)) u129)) ERR_LABEL_FAILED)
    (asserts! (tag-batch-valid (get categories rec)) ERR_LABEL_FAILED)

    (ok true)
  )
)

;; ========================================
;; EMERGENCY PROCEDURES
;; ========================================

(define-public (force-transfer (idx uint) (recipient principal) (reason (string-ascii 64)))
  (let
    (
      (rec (unwrap! (map-get? archive-main-storage { item-id: idx }) ERR_ITEM_ABSENT))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMIN) ERR_AUTH_FAILURE)
    (asserts! (item-present idx) ERR_ITEM_ABSENT)
    (asserts! (addr-valid-check recipient) ERR_ADDR_INVALID)
    (asserts! (> (len reason) u0) ERR_LABEL_FAILED)
    (asserts! (< (len reason) u65) ERR_LABEL_FAILED)
    (asserts! (not (is-eq recipient (get holder rec))) ERR_TOKEN_BREACH)

    (map-set archive-main-storage
      { item-id: idx }
      (merge rec { holder: recipient })
    )

    (map-set peek-permissions
      { item-id: idx, accessor: recipient }
      {
        allowed: true,
        granter: PROTOCOL_ADMIN,
        granted-height: block-height
      }
    )
    (ok true)
  )
)

