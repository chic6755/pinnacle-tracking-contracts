;; pinnacle-tracking-schema

;; Contract deployer address
(define-constant CONTRACT_DEPLOYER tx-sender)

;; Identifier counter for entries
(define-data-var entry-counter uint u0)


;; Core entry storage map
(define-map entry-vault
  { entry-id: uint }
  {
    entry-title: (string-ascii 64),
    owner-address: principal,
    value-metric: uint,
    creation-block: uint,
    location-tag: (string-ascii 32),
    description-field: (string-ascii 128),
    label-set: (list 10 (string-ascii 32))
  }
)

;; Permission tracking map
(define-map permission-vault
  { entry-id: uint, granted-address: principal }
  { 
    is-permitted: bool,
    granter-address: principal,
    grant-block: uint
  }
)

;; Error codes for validation failures
(define-constant ERR_ENTRY_MISSING (err u401))
(define-constant ERR_ENTRY_EXISTS (err u402))
(define-constant ERR_TEXT_INVALID (err u403))
(define-constant ERR_NUMBER_INVALID (err u404))
(define-constant ERR_UNAUTHORIZED (err u405))
(define-constant ERR_BAD_INPUT (err u406))
(define-constant ERR_DISABLED (err u407))
(define-constant ERR_FORBIDDEN (err u408))
(define-constant ERR_AUTH_FAIL (err u409))
(define-constant ERR_INVALID_ADDRESS (err u410))
(define-constant ERR_ALREADY_EXISTS (err u411))
(define-constant ERR_EMPTY_SET (err u412))


;; Saved items tracking map
(define-map saved-items-vault
  { user-address: principal, entry-id: uint }
  {
    save-block: uint,
    update-block: uint
  }
)

;; Public function to revoke permission
(define-public (revoke-access (entry-id uint) (recipient principal))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
      (perm-data (unwrap! (map-get? permission-vault { entry-id: entry-id, granted-address: recipient }) ERR_UNAUTHORIZED))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-owner entry-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq recipient tx-sender)) ERR_AUTH_FAIL)

    (map-delete permission-vault { entry-id: entry-id, granted-address: recipient })
    (if (is-item-saved entry-id recipient)
      (map-delete saved-items-vault { user-address: recipient, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; Read-only function to check permission
(define-read-only (check-access (entry-id uint) (addr principal))
  (ok (has-permission entry-id addr))
)

;; Public function to transfer ownership
(define-public (transfer-ownership (entry-id uint) (new-owner principal))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-owner entry-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_AUTH_FAIL)
    (asserts! (is-address-valid new-owner) ERR_INVALID_ADDRESS)

    (map-set entry-vault
      { entry-id: entry-id }
      (merge entry-data { owner-address: new-owner })
    )

    (map-set permission-vault
      { entry-id: entry-id, granted-address: new-owner }
      {
        is-permitted: true,
        granter-address: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Public function to save item
(define-public (save-item (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (has-permission entry-id tx-sender) ERR_FORBIDDEN)
    (asserts! (not (is-item-saved entry-id tx-sender)) ERR_ALREADY_EXISTS)

    (map-insert saved-items-vault
      { user-address: tx-sender, entry-id: entry-id }
      {
        save-block: block-height,
        update-block: block-height
      }
    )
    (ok true)
  )
)

;; Public function to unsave item
(define-public (unsave-item (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-item-saved entry-id tx-sender) ERR_EMPTY_SET)

    (map-delete saved-items-vault { user-address: tx-sender, entry-id: entry-id })
    (ok true)
  )
)

;; Read-only function to check saved status
(define-read-only (check-saved-status (entry-id uint))
  (ok (is-item-saved entry-id tx-sender))
)

;; Public function with verification code
(define-public (execute-with-verification (entry-id uint) (code uint) (operation (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
      (perm-data (unwrap! (map-get? permission-vault { entry-id: entry-id, granted-address: tx-sender }) ERR_FORBIDDEN))
      (hash-result (+ entry-id block-height (get value-metric entry-data)))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (has-permission entry-id tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len operation) u0) ERR_TEXT_INVALID)
    (asserts! (< (len operation) u33) ERR_TEXT_INVALID)
    (asserts! (> code u0) ERR_AUTH_FAIL)

    (asserts! (is-eq (mod hash-result u1000) (mod code u1000)) ERR_AUTH_FAIL)

    (map-set permission-vault
      { entry-id: entry-id, granted-address: tx-sender }
      (merge perm-data { grant-block: block-height })
    )

    (ok hash-result)
  )
)

;; Public function to log activity
(define-public (log-activity (entry-id uint) (category (string-ascii 32)) (details (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (has-permission entry-id tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len category) u0) ERR_TEXT_INVALID)
    (asserts! (< (len category) u33) ERR_TEXT_INVALID)
    (asserts! (> (len details) u0) ERR_TEXT_INVALID)
    (asserts! (< (len details) u97) ERR_TEXT_INVALID)

    (map-set permission-vault
      { entry-id: entry-id, granted-address: tx-sender }
      { 
        is-permitted: true,
        granter-address: tx-sender,
        grant-block: block-height
      }
    )

    (ok block-height)
  )
)

;; Public function to validate integrity
(define-public (validate-integrity (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
      (owner-perm (map-get? permission-vault { entry-id: entry-id, granted-address: (get owner-address entry-data) }))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-owner entry-id tx-sender) ERR_UNAUTHORIZED)

    (asserts! (is-some owner-perm) ERR_FORBIDDEN)
    (asserts! (and (> (len (get entry-title entry-data)) u0) (< (len (get entry-title entry-data)) u65)) ERR_TEXT_INVALID)
    (asserts! (and (> (get value-metric entry-data) u0) (< (get value-metric entry-data) u1000000000)) ERR_NUMBER_INVALID)
    (asserts! (and (> (len (get location-tag entry-data)) u0) (< (len (get location-tag entry-data)) u33)) ERR_BAD_INPUT)
    (asserts! (and (> (len (get description-field entry-data)) u0) (< (len (get description-field entry-data)) u129)) ERR_TEXT_INVALID)
    (asserts! (are-labels-valid (get label-set entry-data)) ERR_TEXT_INVALID)

    (ok true)
  )
)

;; Administrative override function
(define-public (admin-force-transfer (entry-id uint) (new-owner principal) (reason (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_DEPLOYER) ERR_UNAUTHORIZED)
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-address-valid new-owner) ERR_INVALID_ADDRESS)
    (asserts! (> (len reason) u0) ERR_TEXT_INVALID)
    (asserts! (< (len reason) u65) ERR_TEXT_INVALID)
    (asserts! (not (is-eq new-owner (get owner-address entry-data))) ERR_AUTH_FAIL)

    (map-set entry-vault
      { entry-id: entry-id }
      (merge entry-data { owner-address: new-owner })
    )

    (map-set permission-vault
      { entry-id: entry-id, granted-address: new-owner }
      {
        is-permitted: true,
        granter-address: CONTRACT_DEPLOYER,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Public function to reset permissions
(define-public (reset-all-permissions (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-owner entry-id tx-sender) ERR_UNAUTHORIZED)

    (map-set permission-vault
      { entry-id: entry-id, granted-address: tx-sender }
      { 
        is-permitted: true,
        granter-address: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)


;; Helper to check if label is valid
(define-private (is-label-valid (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Helper to validate label collection
(define-private (are-labels-valid (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-label-valid labels)) (len labels))
  )
)

;; Helper to validate principal address
(define-private (is-address-valid (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Helper to check entry existence
(define-private (does-entry-exist (entry-id uint))
  (is-some (map-get? entry-vault { entry-id: entry-id }))
)

;; Helper to verify ownership
(define-private (is-owner (entry-id uint) (addr principal))
  (match (map-get? entry-vault { entry-id: entry-id })
    entry-data (is-eq (get owner-address entry-data) addr)
    false
  )
)

;; Helper to get value metric
(define-private (get-value-metric (entry-id uint))
  (default-to u0 
    (get value-metric 
      (map-get? entry-vault { entry-id: entry-id })
    )
  )
)

;; Helper to check permissions
(define-private (has-permission (entry-id uint) (addr principal))
  (match (map-get? permission-vault { entry-id: entry-id, granted-address: addr })
    perm-data (get is-permitted perm-data)
    false
  )
)

;; Helper to check if item is saved
(define-private (is-item-saved (entry-id uint) (addr principal))
  (is-some (map-get? saved-items-vault { user-address: addr, entry-id: entry-id }))
)

;; Public function to create new entry
(define-public (register-new-entry (title (string-ascii 64)) (metric uint) (tag (string-ascii 32)) 
                                  (description (string-ascii 128)) (labels (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get entry-counter) u1))
    )
    (asserts! (> (len title) u0) ERR_TEXT_INVALID)
    (asserts! (< (len title) u65) ERR_TEXT_INVALID)
    (asserts! (> metric u0) ERR_NUMBER_INVALID)
    (asserts! (< metric u1000000000) ERR_NUMBER_INVALID)
    (asserts! (> (len tag) u0) ERR_BAD_INPUT)
    (asserts! (< (len tag) u33) ERR_BAD_INPUT)
    (asserts! (> (len description) u0) ERR_TEXT_INVALID)
    (asserts! (< (len description) u129) ERR_TEXT_INVALID)
    (asserts! (are-labels-valid labels) ERR_TEXT_INVALID)

    (map-insert entry-vault
      { entry-id: new-entry-id }
      {
        entry-title: title,
        owner-address: tx-sender,
        value-metric: metric,
        creation-block: block-height,
        location-tag: tag,
        description-field: description,
        label-set: labels
      }
    )

    (map-insert permission-vault
      { entry-id: new-entry-id, granted-address: tx-sender }
      { 
        is-permitted: true,
        granter-address: tx-sender,
        grant-block: block-height
      }
    )
    (var-set entry-counter new-entry-id)
    (ok new-entry-id)
  )
)

;; Public function to update entry
(define-public (update-existing-entry (entry-id uint) (new-title (string-ascii 64)) (new-metric uint) 
                                  (new-tag (string-ascii 32)) (new-description (string-ascii 128)) 
                                  (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get owner-address entry-data) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len new-title) u0) ERR_TEXT_INVALID)
    (asserts! (< (len new-title) u65) ERR_TEXT_INVALID)
    (asserts! (> new-metric u0) ERR_NUMBER_INVALID)
    (asserts! (< new-metric u1000000000) ERR_NUMBER_INVALID)
    (asserts! (> (len new-tag) u0) ERR_BAD_INPUT)
    (asserts! (< (len new-tag) u33) ERR_BAD_INPUT)
    (asserts! (> (len new-description) u0) ERR_TEXT_INVALID)
    (asserts! (< (len new-description) u129) ERR_TEXT_INVALID)
    (asserts! (are-labels-valid new-labels) ERR_TEXT_INVALID)

    (map-set entry-vault
      { entry-id: entry-id }
      (merge entry-data { 
        entry-title: new-title, 
        value-metric: new-metric, 
        location-tag: new-tag, 
        description-field: new-description, 
        label-set: new-labels 
      })
    )
    (ok true)
  )
)

;; Public function to delete entry
(define-public (delete-entry (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get owner-address entry-data) tx-sender) ERR_UNAUTHORIZED)

    (map-delete entry-vault { entry-id: entry-id })
    (ok true)
  )
)

;; Public function to grant permission
(define-public (grant-access (entry-id uint) (recipient principal))
  (let
    (
      (entry-data (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (does-entry-exist entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-owner entry-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq recipient tx-sender)) ERR_AUTH_FAIL)

    (map-set permission-vault
      { entry-id: entry-id, granted-address: recipient }
      { 
        is-permitted: true,
        granter-address: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)


