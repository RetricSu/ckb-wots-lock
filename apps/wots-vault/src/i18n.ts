export type Locale = "en" | "zh";

export const DEFAULT_LOCALE: Locale = "en";
export const LOCALE_STORAGE_KEY = "wots-vault-locale";

export function loadInitialLocale(): Locale {
  try {
    const saved = localStorage.getItem(LOCALE_STORAGE_KEY);
    return saved === "zh" ? "zh" : "en";
  } catch {
    return DEFAULT_LOCALE;
  }
}

export interface Translations {
  common: {
    copy: string;
    copied: string;
    close: string;
    clear: string;
    testnetShort: string;
    devnetShort: string;
    testnetFull: string;
    devnetFull: string;
    previewTag: string;
    confirmed: string;
  };
  nav: {
    mainNavAria: string;
    assets: string;
    principle: string;
    settings: string;
    vaultsTitle: string;
    createVaultAria: string;
    switchNetworkTitle: string;
    refreshStatusTitle: string;
    switchToLight: string;
    switchToDark: string;
    languageSwitchTitle: string;
    lockVaultTitle: string;
  };
  auth: {
    brandSubtitle: string;
    securityBadge: string;
    tabCreate: string;
    tabUnlock: string;
    tabImport: string;
    createTitle: string;
    createSub: string;
    unlockTitle: string;
    unlockSub: string;
    importTitle: string;
    importSub: string;
    passphraseLabel: string;
    passphrasePlaceholder: string;
    confirmLabel: string;
    confirmPlaceholder: string;
    createBtn: string;
    unlockBtn: string;
    backupFileLabel: string;
    chooseFileBtn: string;
    backupPastePlaceholder: string;
    importBtn: string;
    passphraseTooShort: string;
    passphraseMismatch: string;
    missingBackupErr: string;
    creatingBusy: string;
    unlockingBusy: string;
    importingBusy: string;
    createdOk: string;
    unlockedOk: string;
    importedOk: string;
    lockedOk: string;
  };
  badge: {
    funded: string;
    unused: string;
    pending: string;
    burned: string;
    keyErased: string;
    pendingBackup: string;
    guardPaired: string;
    guardUnpaired: string;
    handoverRequired: string;
    resyncRequired: string;
    recoveryPending: string;
  };
  hero: {
    vaultName: (index: number) => string;
    unusedSub: string;
    fundedSub: (cells: number) => string;
    burnedPendingSub: string;
    burnedConfirmedSub: string;
    send: string;
    receive: string;
    speedUp: string;
    howItWorks: string;
  };
  tabs: {
    assets: string;
    allVaults: (count: number) => string;
    activity: (count: number) => string;
  };
  home: {
    liveCellsCount: (count: number) => string;
    noAssetsTitle: string;
    noAssetsSub: string;
    getReceiveAddr: string;
    oneOffSweep: string;
    bumpedCount: (count: number) => string;
    speedUpBtn: string;
    explorerLink: string;
    vaultIsolationNote: string;
    createVaultBtn: string;
    noActivity: string;
    inspectChainsLink: string;
    loadingVaults: string;
  };
  principle: {
    title: string;
    subtitle: string;
    signedTag: string;
    computing: string;
  };
  settings: {
    title: string;
    networkTitle: string;
    networkSub: string;
    protocolTitle: string;
    protocolSub: string;
    codeHashTitle: string;
    deployTxLink: string;
    appearanceTitle: string;
    appearanceSub: string;
    dark: string;
    light: string;
    languageTitle: string;
    languageSub: string;
    langEnglish: string;
    langChinese: string;
    feePayerTitle: string;
    feePayerSub: string;
    feePayerPlaceholder: string;
    feePayerConfigured: (addr: string) => string;
    feePayerNotConfigured: string;
    keystoreTitle: string;
    keystoreSub: (active: number, burned: number) => string;
    keystoreCipher: string;
    exportBackupBtn: string;
    importBackupBtn: string;
    lockNowBtn: string;
    changePassTitle: string;
    changePassSub: string;
    currPassPlaceholder: string;
    newPassPlaceholder: string;
    confirmPassPlaceholder: string;
    changePassBtn: string;
    importModalTitle: string;
    importModalSub: string;
  };
  receive: {
    dialogAria: string;
    title: (index: number) => string;
    networkHint: (networkFull: string) => string;
    copyAddress: string;
    faucetLink: string;
  };
  send: {
    dialogAria: string;
    titleForm: (index: number) => string;
    titleConfirm: string;
    amountLabel: string;
    fullSweepBadge: string;
    destLabel: string;
    feeModeLabel: string;
    selfPaidTitle: string;
    selfPaidSub: string;
    partialTitle: string;
    partialSub: string;
    partialFeeMissingNotice: string;
    goToSettings: string;
    initFeeLabel: string;
    feeLowLabel: string;
    feeStdLabel: string;
    feeFastLabel: string;
    nextBtn: string;
    backBtn: string;
    holdToSignIdle: string;
    holdToSignHolding: string;
    receiptAmount: string;
    receiptRecipient: string;
    receiptFee: string;
    receiptFeeSponsor: (shannons: number) => string;
    receiptFeeVault: (ckb: string) => string;
    receiptScheme: string;
    receiptDigest: string;
    burnWarning: (index: number) => string;
  };
  speedup: {
    dialogAria: string;
    title: string;
    desc: (bytes: number) => string;
    currentTx: string;
    currentFee: string;
    frozenSig: string;
    frozenSigVal: (bytes: number, bumps: number) => string;
    newFeeLabel: string;
    fastPreset: string;
    feeMissingNotice: string;
    confirmBtn: string;
  };
  messages: {
    connecting: (networkFull: string) => string;
    syncPreviewOk: (tip: string) => string;
    syncingChain: string;
    creatingVault: string;
    createdVaultOk: (index: number) => string;
    enterDestErr: string;
    preparingTx: string;
    vaultBurnedErr: string;
    minInitFeeErr: string;
    partialKeyMissingErr: string;
    signingAndBurning: (index: number) => string;
    broadcastingPartial: string;
    waitingCommit: string;
    broadcastPreviewPartialOk: (bytes: number) => string;
    broadcastPreviewCommittedOk: (hash: string) => string;
    broadcastOk: (status: string, hash: string, cycles: string) => string;
    newFeeTooLowErr: (nextFee: string, currFee: string) => string;
    missingPartialPayloadErr: string;
    previewBumpOk: (status: string, bytes: number, fee: string) => string;
    bumpingFeeBusy: (fee: string) => string;
    bumpSuccessOk: (status: string, hash: string, cycles: string) => string;
    backupExportedOk: (filename: string) => string;
    changingPassBusy: string;
    passChangedOk: string;
  };
  inspector: {
    title: string;
    subtitleV2: string;
    subtitleV1: string;
    subtitleCompare: string;
    tablistAria: string;
    tabV2: string;
    tabV1: string;
    tabCompare: string;
    measuredCycles: (cycles: string) => string;
    stepsAria: string;
    step1Title: string;
    step1SubPartial: string;
    step1SubAll: string;
    step2TitleV2: (ctr: string) => string;
    step2TitleV1: (csum: number) => string;
    step2ValV2: string;
    step2ValV1: string;
    step2SubV2: string;
    step2SubV1: (csum: number) => string;
    step3Title: (bytes: number) => string;
    step3ValV2: (partial: boolean) => string;
    step3ValV1: (partial: boolean) => string;
    step3Sub: string;
    step4Title: string;
    step4Val: (shortHex: string) => string;
    step4Sub: (steps: string) => string;
    microAria: string;
    microLabelV1Csum: (csumIdx: number, fullIdx: number) => string;
    microLabelV1Msg: (idx: number) => string;
    microLabelV2: (idx: number) => string;
    microTitle: string;
    microStepSummary: (digit: number, max: number) => string;
    skOrigin: string;
    skOriginSub: string;
    walletHashProgress: (digit: number) => string;
    vmRecoverProgress: (recover: number) => string;
    sigTag: (idx: number, digit: number) => string;
    directionHint: string;
    pkTarget: string;
    pkTargetSub: (max: number) => string;
    whyNoForgeTitle: string;
    whyNoForgeV2: string;
    whyNoForgeV1: (csum: number) => string;
    matrixPrompt: string;
    legendSign: string;
    legendRecover: (max: number) => string;
    legendCsum: string;
    chainTooltipV2: (idx: number, d: number, r: number) => string;
    chainRecoverSub: (r: number) => string;
    chainTooltipV1Msg: (idx: number, d: number, r: number) => string;
    chainTooltipV1Csum: (idx: number, d: number, r: number) => string;
    cmpV1Bar: string;
    cmpV2Bar: string;
    cmpSmaller: (ratio: string) => string;
    cmpColMetric: string;
    cmpColV1: string;
    cmpColV2: string;
    cmpColGain: string;
    cmpRowSize: string;
    cmpRowSizeV1: (b: string) => string;
    cmpRowSizeV2: (b: string) => string;
    cmpRowChains: string;
    cmpRowChainsV1: string;
    cmpRowChainsV2: string;
    cmpRowChainsGain: string;
    cmpRowGuard: string;
    cmpRowGuardV1: string;
    cmpRowGuardV2: (ctr: number) => string;
    cmpRowGuardGain: string;
    cmpRowHash: string;
    cmpRowHashV1: string;
    cmpRowHashV2: string;
    cmpRowHashGain: string;
    cmpRowSha: string;
    cmpRowShaCount: (n: string) => string;
    cmpRowShaLess: (pct: string) => string;
    cmpRowShaMore: (diff: string) => string;
    cmpRowCycles: string;
    cmpRowCyclesGain: string;
  };
  guard: {
    sectionTitle: string;
    sectionSub: string;
    deviceNameLabel: string;
    saveNameBtn: string;
    deviceIdLabel: string;
    revisionLabel: string;
    pendingBackupsLabel: string;
    unsyncedBurnsLabel: string;
    pairBtn: string;
    repairBtn: string;
    handoverBtn: string;
    resyncBtn: string;
    openCompanionBtn: string;
    lostPhoneBtn: string;
    companionUrlHint: string;
    handoverBanner: string;
    resyncBanner: string;
    recoveryBanner: string;
    resumeRecoveryBtn: string;
    chainSyncRequiredErr: string;
    pendingBackupBanner: (index: number) => string;
    completeBackupBtn: string;
    receiveLockedHint: string;
    syncBurnBtn: string;
    retryBroadcastBtn: string;
    retryBroadcastSub: string;
    modalPairTitle: string;
    modalPairSubInline: string;
    modalPairSubExternal: string;
    modalBackupTitle: (index: number) => string;
    modalBackupSub: string;
    modalBurnTitle: (index: number) => string;
    modalBurnSub: string;
    modalHandoverTitle: string;
    modalHandoverSub: string;
    codeInputLabel: string;
    codeInputPlaceholder: string;
    confirmCodeBtn: string;
    copyUriBtn: string;
    skipForNowBtn: string;
    sendApproveTitle: string;
    sendApproveSub: string;
    sendApproveInputPlaceholder: string;
    sendApproveRequiredHint: string;
    lostPhoneTitle: string;
    lostPhoneWarn: string;
    lostPhoneVerifyChainBtn: string;
    lostPhoneChainVerified: (tip: string) => string;
    lostPhoneMetaDevice: string;
    lostPhoneMetaRev: string;
    lostPhoneMetaVaults: string;
    lostPhoneMetaLatest: string;
    lostPhoneCheckbox: string;
    lostPhonePassLabel: string;
    lostPhoneConfirmBtn: string;
    pairConfirmedOk: string;
    backupConfirmedOk: (index: number) => string;
    burnSyncedOk: (index: number) => string;
    handoverConfirmedOk: string;
    deviceNameSavedOk: string;
    retryBroadcastOk: (status: string, hash: string) => string;
    exportBaseFirstBtn: string;
  };
  mobile: {
    title: string;
    subtitle: string;
    backToDesktop: string;
    statusPaired: string;
    statusUnpaired: string;
    activePc: string;
    noActivePc: string;
    statPatches: string;
    statApproved: string;
    statBurned: string;
    saveShadowBtn: string;
    saveShadowUnsaved: (count: number) => string;
    itpWarning: string;
    attachBaseBtn: string;
    exportStateBtn: string;
    importStateBtn: string;
    resetGuardBtn: string;
    scannerTitle: string;
    startCameraBtn: string;
    stopCameraBtn: string;
    scanPhotoBtn: string;
    pastePlaceholder: string;
    processUriBtn: string;
    cameraError: (err: string) => string;
    noQrInPhoto: string;
    codeCardTitle: (domain: string) => string;
    codeCardHint: string;
    dismissBtn: string;
    pairTitle: string;
    pairInlineOk: string;
    pairNeedBase: string;
    pairBaseMatched: string;
    pairBaseMismatch: string;
    pairConfirmBtn: string;
    backupTitle: (index: number) => string;
    backupIdempotentNote: string;
    backupConfirmBtn: string;
    approveTitle: (index: number) => string;
    approveIdempotentNote: string;
    approveConfirmBtn: string;
    approveWarn: string;
    blockInactiveTitle: string;
    blockInactiveDesc: (incomingId: string, activeId: string) => string;
    blockDoubleSignTitle: string;
    blockDoubleSignDesc: (prevDigest: string, newDigest: string) => string;
    blockStaleHandoverTitle: string;
    blockStaleHandoverDesc: (incomingRev: number, phoneRev: number) => string;
    blockHandoverRevWindowTitle: string;
    blockHandoverRevWindowDesc: (incomingRev: number, phoneRev: number) => string;
    blockHandoverSamePcTitle: string;
    blockHandoverSamePcDesc: string;
    blockHandoverUnpairedTitle: string;
    blockHandoverUnpairedDesc: string;
    blockPairOtherPcTitle: string;
    blockPairOtherPcDesc: (incomingId: string, activeId: string) => string;
    blockStalePairTitle: string;
    blockStalePairDesc: (incomingRev: number, phoneRev: number) => string;
    blockUnauthenticatedQrTitle: string;
    blockUnauthenticatedQrDesc: string;
    blockUnbroadcastBurnTitle: string;
    blockUnbroadcastBurnDesc: string;
    blockConflictingBackupTitle: string;
    blockConflictingBackupDesc: string;
    blockSaltMismatchTitle: string;
    blockSaltMismatchDesc: string;
    burnTitle: (index: number) => string;
    burnConfirmBtn: string;
    handoverTitle: string;
    handoverWarn: (oldName: string, newName: string) => string;
    handoverConfirmBtn: string;
    savedShadowOk: (filename: string) => string;
    stateImportedOk: string;
    stateExportedOk: string;
    guardResetOk: string;
    baseAttachedOk: string;
  };
}

export const TRANSLATIONS: Record<Locale, Translations> = {
  en: {
    common: {
      copy: "Copy",
      copied: "Copied",
      close: "Close",
      clear: "Clear",
      testnetShort: "Testnet",
      devnetShort: "Devnet",
      testnetFull: "Pudge Testnet",
      devnetFull: "Local Devnet",
      previewTag: "Preview",
      confirmed: "Confirmed",
    },
    nav: {
      mainNavAria: "Primary navigation",
      assets: "Assets",
      principle: "How It Works",
      settings: "Settings",
      vaultsTitle: "One-Off Vaults",
      createVaultAria: "New one-off vault",
      switchNetworkTitle: "Switch network (Testnet / Devnet)",
      refreshStatusTitle: "Refresh on-chain state",
      switchToLight: "Light theme",
      switchToDark: "Dark theme",
      languageSwitchTitle: "Switch language (EN / 中文)",
      lockVaultTitle: "Lock WOOV keystore",
    },
    auth: {
      brandSubtitle: "WOTS One-Off Vault · Post-Quantum CKB Custody",
      securityBadge: "Argon2id + AES-256-GCM · Rust-Only Keys · True Cryptographic Burn",
      tabCreate: "New Keystore",
      tabUnlock: "Unlock",
      tabImport: "Import .woov",
      createTitle: "Protect Your One-Off Vaults",
      createSub:
        "Set a passphrase to encrypt vault secret keys locally (~/.woov/keystore.enc, 0600). Secret keys never enter the WebView, and spent vault keys are permanently erased on disk.",
      unlockTitle: "Unlock WOOV Keystore",
      unlockSub:
        "Enter your passphrase to decrypt active WOTS signing keys into Rust memory (`RLIMIT_CORE=0`, `zeroize`).",
      importTitle: "Restore Encrypted .woov Backup",
      importSub: "Select or paste an encrypted `.woov` backup file and enter its passphrase.",
      passphraseLabel: "Keystore Passphrase (min 8 chars)",
      passphrasePlaceholder: "Enter strong passphrase...",
      confirmLabel: "Confirm Passphrase",
      confirmPlaceholder: "Re-enter passphrase...",
      createBtn: "Create Encrypted Keystore",
      unlockBtn: "Unlock WOOV",
      backupFileLabel: "Encrypted .woov Backup",
      chooseFileBtn: "Choose .woov File",
      backupPastePlaceholder: 'Paste encrypted `.woov` JSON backup (`"format": "woov-keystore"`)...',
      importBtn: "Decrypt & Restore Backup",
      passphraseTooShort: "Passphrase must be at least 8 characters",
      passphraseMismatch: "Passphrases do not match",
      missingBackupErr: "Select or paste an encrypted .woov backup first",
      creatingBusy: "Deriving Argon2id key & creating encrypted keystore...",
      unlockingBusy: "Deriving Argon2id key & decrypting keystore...",
      importingBusy: "Verifying & restoring encrypted .woov backup...",
      createdOk: "Created encrypted WOOV keystore",
      unlockedOk: "WOOV keystore unlocked",
      importedOk: "Restored encrypted .woov backup",
      lockedOk: "WOOV keystore locked & memory zeroized",
    },
    badge: {
      funded: "Ready",
      unused: "Unused",
      pending: "Pending",
      burned: "Burned",
      keyErased: "Key Erased",
      pendingBackup: "Pending Backup",
      guardPaired: "Guarded",
      guardUnpaired: "Unpaired",
      handoverRequired: "Handover Required",
      resyncRequired: "Resync Required",
      recoveryPending: "Recovery Pending",
    },
    hero: {
      vaultName: (i) => `Vault #${i}`,
      unusedSub: "Fresh one-off post-quantum address · Not funded yet",
      fundedSub: (cells) => `${cells} Live Cell${cells === 1 ? "" : "s"} · Single-spend sweep only`,
      burnedPendingSub: "Signed & key cryptographically erased · Confirming (RBF supported)",
      burnedConfirmedSub: "Signed & secret key cryptographically erased · Funds swept",
      send: "Send",
      receive: "Receive",
      speedUp: "Speed Up",
      howItWorks: "Inspect",
    },
    tabs: {
      assets: "Assets",
      allVaults: (n) => `All Vaults (${n})`,
      activity: (n) => `Activity (${n})`,
    },
    home: {
      liveCellsCount: (n) => `${n} Live Cell${n === 1 ? "" : "s"}`,
      noAssetsTitle: "No funds received yet",
      noAssetsSub: "Open Receive to get the QR code or fund from Pudge Testnet Faucet / external wallet.",
      getReceiveAddr: "Receive Address",
      oneOffSweep: "One-Off Sweep",
      bumpedCount: (n) => `Bumped ${n}x`,
      speedUpBtn: "Bump Fee",
      explorerLink: "Explorer",
      vaultIsolationNote: "Each one-off vault signs at most once and stays strictly isolated.",
      createVaultBtn: "New One-Off Vault",
      noActivity: "No signed transactions yet",
      inspectChainsLink: "Chains",
      loadingVaults: "Loading vaults...",
    },
    principle: {
      title: "Post-Quantum Hash Chain Inspector",
      subtitle:
        "Click any chain below to trace how the private key advances its first half and CKB-VM completes the rest on-chain.",
      signedTag: " (Signed)",
      computing: "Computing dual hash chain mapping...",
    },
    settings: {
      title: "Wallet & Protocol Settings",
      networkTitle: "Network",
      networkSub: "Switch between CKB Pudge Testnet and local offckb Devnet",
      protocolTitle: "Lock Script Version",
      protocolSub: "Testnet defaults to v2 Type ID; Devnet supports v1 comparison",
      codeHashTitle: "Contract Type ID code_hash",
      deployTxLink: "Deploy Tx",
      appearanceTitle: "Appearance",
      appearanceSub: "High-contrast matte dark and crisp light themes",
      dark: "Dark",
      light: "Light",
      languageTitle: "Language",
      languageSub: "Switch desktop interface language (defaults to English)",
      langEnglish: "English",
      langChinese: "中文",
      feePayerTitle: "Optional External Fee Payer (BYO Key)",
      feePayerSub:
        "Used only when choosing Partial Sighash (0x01) RBF bumps. Kept in memory only; leave blank for standalone Vault Self-Paid.",
      feePayerPlaceholder: "0x... (optional Secp256k1 private key)",
      feePayerConfigured: (addr) => `Active: ${addr}`,
      feePayerNotConfigured: "Not configured (standalone Vault Self-Paid active)",
      keystoreTitle: "Encrypted Per-Vault Keystore",
      keystoreSub: (active, burned) =>
        `Argon2id + AES-256-GCM (0600) · ${active} active key${active === 1 ? "" : "s"}, ${burned} cryptographically erased`,
      keystoreCipher: "AES-256-GCM + zeroize",
      exportBackupBtn: "Export .woov Backup",
      importBackupBtn: "Import .woov",
      lockNowBtn: "Lock WOOV",
      changePassTitle: "Change Keystore Passphrase",
      changePassSub: "Re-encrypts ~/.woov/keystore.enc with a new Argon2id salt & AES-GCM nonce",
      currPassPlaceholder: "Current passphrase",
      newPassPlaceholder: "New passphrase (min 8 chars)",
      confirmPassPlaceholder: "Confirm new passphrase",
      changePassBtn: "Update Passphrase",
      importModalTitle: "Import Encrypted .woov Backup",
      importModalSub:
        "Replaces the local keystore after verifying decryption with the backup's passphrase.",
    },
    receive: {
      dialogAria: "Receive Address",
      title: (i) => `Receive · Vault #${i}`,
      networkHint: (net) => `Nervos CKB (${net}) only · One-off post-quantum address`,
      copyAddress: "Copy Address",
      faucetLink: "Pudge Testnet Faucet",
    },
    send: {
      dialogAria: "Send Transaction",
      titleForm: (i) => `Send · Vault #${i}`,
      titleConfirm: "Confirm Signature (SignGuard)",
      amountLabel: "Sweep full balance (change outputs disabled for one-off safety)",
      fullSweepBadge: "Full Sweep",
      destLabel: "Recipient Address",
      feeModeLabel: "Fee & Sighash Mode",
      selfPaidTitle: "Vault Self-Paid (Recommended)",
      selfPaidSub: "RFC 446 0x00 · Standalone, no extra key needed",
      partialTitle: "External Fee Payer (RBF)",
      partialSub: "Partial 0x01 · Bump fee without re-signing",
      partialFeeMissingNotice:
        "Partial Sighash needs your own Secp256k1 fee-payer key to cover miner fees. Add one in Settings (kept in memory only).",
      goToSettings: "Open Settings",
      initFeeLabel: "Initial Miner Fee (shannons)",
      feeLowLabel: "Low 2,000 (test RBF)",
      feeStdLabel: "Standard 50,000",
      feeFastLabel: "Fast 500,000",
      nextBtn: "Review Transaction",
      backBtn: "Back & Edit",
      holdToSignIdle: "Hold 1.2s to Sign Once",
      holdToSignHolding: "Keep holding to sign...",
      receiptAmount: "Amount Sent",
      receiptRecipient: "Recipient",
      receiptFee: "Miner Fee",
      receiptFeeSponsor: (s) => `External Fee Payer (${s.toLocaleString()} shannons)`,
      receiptFeeVault: (ckb) => `${ckb} CKB (from Vault)`,
      receiptScheme: "Signature Scheme",
      receiptDigest: "Message Digest",
      burnWarning: (i) =>
        `Once signed and broadcast, Vault #${i}'s private key is permanently burned and cannot sign again.`,
    },
    speedup: {
      dialogAria: "Speed Up Transaction",
      title: "Speed Up Transaction (Keyless RBF)",
      desc: (bytes) =>
        `Reuses the frozen ${bytes} B WOTS signature and replaces only the external fee-payer input in the mempool without touching the WOTS private key.`,
      currentTx: "Current Tx",
      currentFee: "Current Fee",
      frozenSig: "Frozen Signature",
      frozenSigVal: (bytes, bumps) => `${bytes} B (bumped ${bumps}x)`,
      newFeeLabel: "Select New Miner Fee (shannons)",
      fastPreset: "Fast",
      feeMissingNotice:
        "RBF fee bumps require your own Secp256k1 fee-payer key. Configure one in Settings (in-memory only).",
      confirmBtn: "Broadcast Keyless RBF",
    },
    messages: {
      connecting: (net) => `Connecting to ${net}...`,
      syncPreviewOk: (tip) => `Synced preview chain state (Tip #${tip})`,
      syncingChain: "Syncing on-chain state...",
      creatingVault: "Generating independent one-off vault...",
      createdVaultOk: (i) => `Created isolated one-off Vault #${i}`,
      enterDestErr: "Please enter a recipient address",
      preparingTx: "Building transaction and signing digest...",
      vaultBurnedErr: "Vault is already burned; double-signing is blocked.",
      minInitFeeErr: "Initial fee must be at least 1,000 shannons",
      partialKeyMissingErr: "Configure an external fee-payer key in Settings before using Partial Sighash.",
      signingAndBurning: (i) => `Signing and permanently burning Vault #${i}...`,
      broadcastingPartial: "Broadcasting Partial Sighash transaction with external fee payer...",
      waitingCommit: "Estimating cycles and waiting for confirmation...",
      broadcastPreviewPartialOk: (bytes) =>
        `Signed and froze ${bytes} B signature; tx confirming (ready for keyless RBF bump)`,
      broadcastPreviewCommittedOk: (hash) => `Transaction signed and confirmed: ${hash}`,
      broadcastOk: (st, hash, cycles) => `Broadcast (${st}): ${hash} (${cycles} cycles)`,
      newFeeTooLowErr: (nextFee, currFee) =>
        `New fee (${nextFee} shannons) must exceed current (${currFee} shannons)`,
      missingPartialPayloadErr: "Missing frozen Partial Sighash payload; cannot speed up.",
      previewBumpOk: (st, bytes, fee) =>
        `Fee bump succeeded (${st})! Reused the same ${bytes} B frozen signature with ${fee} shannons.`,
      bumpingFeeBusy: (fee) =>
        `Reusing frozen signature to bump miner fee to ${fee} shannons...`,
      bumpSuccessOk: (st, hash, cycles) => `RBF bump succeeded (${st}): ${hash} (${cycles} cycles)`,
      backupExportedOk: (filename) => `Exported encrypted backup: ${filename}`,
      changingPassBusy: "Re-encrypting keystore with new Argon2id passphrase...",
      passChangedOk: "Keystore passphrase updated",
    },
    inspector: {
      title: "WOTS Verification Walkthrough",
      subtitleV2:
        'No math memorization needed: pick any chain below to see "wallet hashes the prefix, CKB-VM finishes the suffix" and why forgery is impossible.',
      subtitleV1:
        "RFC 8391 baseline: 64 nibble message chains + 3 checksum chains, directly comparable against v2 on the same digest.",
      subtitleCompare:
        "Side-by-side comparison of witness size, chain count, SHA-256 steps, and real CKB-VM cycles on the same 32B digest.",
      tablistAria: "Inspector View",
      tabV2: "v2 WOTS+C (16 Chains)",
      tabV1: "v1 RFC 8391 (67 Chains)",
      tabCompare: "v1 vs v2",
      measuredCycles: (cycles) => `${cycles} cycles`,
      stepsAria: "Signing and on-chain verification pipeline",
      step1Title: "Tx Digest (32 B)",
      step1SubPartial: "Partial 0x01 (Input + Output[0])",
      step1SubAll: "RFC 446 (locks full transaction)",
      step2TitleV2: (ctr) => `Grinding (ctr = ${ctr})`,
      step2TitleV1: (csum) => `Split + Checksum (${csum})`,
      step2ValV2: "Sum locked at 2,040",
      step2ValV1: "64 msg + 3 checksum chains",
      step2SubV2: "Constant sum, zero checksum chains",
      step2SubV1: (csum) => `Checksum ${csum} / 960 blocks cheating`,
      step3Title: (b) => `Witness (${b} B)`,
      step3ValV2: (p) => (p ? "0x01 + 16 sig + salt" : "16 sig + 32B salt + 4B"),
      step3ValV1: (p) => (p ? "0x01 + 67 sig + seed" : "67 sig + 32B seed"),
      step3Sub: "Packed in Witness for CKB miners",
      step4Title: "CKB-VM Verify",
      step4Val: (h) => `Matches ${h}`,
      step4Sub: (s) => `VM runs remaining ${s} steps to pk`,
      microAria: "Single-chain microscope",
      microLabelV1Csum: (c, f) => `Checksum C${c} (#${f})`,
      microLabelV1Msg: (i) => `Message Chain #${i}`,
      microLabelV2: (i) => `Byte Chain #${i}`,
      microTitle: "Chain Microscope: Signing vs. On-Chain Recovery",
      microStepSummary: (d, m) => `Signed step ${d} / ${m}`,
      skOrigin: "Secret Origin",
      skOriginSub: "Step 0 · Local only",
      walletHashProgress: (d) => `Wallet hashes ${d}x →`,
      vmRecoverProgress: (r) => `CKB-VM finishes ${r}x →`,
      sigTag: (i, d) => `sig[${i}] · step ${d}`,
      directionHint: "One-way hashing (→ fast forward, ← impossible backward)",
      pkTarget: "Public Endpoint",
      pkTargetSub: (m) => `Step ${m} · hashed into lock.args`,
      whyNoForgeTitle: "Why unforgeable & strictly one-time?",
      whyNoForgeV2:
        "Hashes only move left-to-right. An attacker holding sig can step further right, never backward left. v2 locks the sum of all 16 byte steps strictly to 2,040: increasing any chain for a forged tx forces another chain lower (requiring hash inversion). Signing a second tx with the same key exposes earlier nodes and breaks that invariant—so vaults burn immediately.",
      whyNoForgeV1: (csum) =>
        `Hashes only move forward, never backward. RFC 8391 appends 3 checksum chains tracking remaining steps (currently ${csum}): pushing any message digit forward shrinks the checksum (forcing hash inversion on checksum chains), preventing forgery—and never sign twice.`,
      matrixPrompt: "Select any chain below to inspect its signing & VM recovery split above:",
      legendSign: "Wallet Sign (0 → d)",
      legendRecover: (m) => `VM Recover (d → ${m})`,
      legendCsum: "Checksum Chain",
      chainTooltipV2: (i, d, r) => `Chain #${i}: sign ${d} steps, VM recovers ${r} steps`,
      chainRecoverSub: (r) => `VM +${r}`,
      chainTooltipV1Msg: (i, d, r) => `Msg Chain #${i}: sign ${d}, VM +${r}`,
      chainTooltipV1Csum: (i, d, r) => `Checksum C${i}: sign ${d}, VM +${r}`,
      cmpV1Bar: "v1 RFC 8391 Witness",
      cmpV2Bar: "v2 WOTS+C Witness",
      cmpSmaller: (r) => `${r}x smaller`,
      cmpColMetric: "Metric",
      cmpColV1: "v1: RFC 8391 WOTS+",
      cmpColV2: "v2: One-Off WOTS+C (Recommended)",
      cmpColGain: "Improvement",
      cmpRowSize: "Witness Lock Payload",
      cmpRowSizeV1: (b) => `${b} B`,
      cmpRowSizeV2: (b) => `${b} B`,
      cmpRowChains: "Total Hash Chains",
      cmpRowChainsV1: "67 chains (64 + 3 checksum)",
      cmpRowChainsV2: "16 chains (no checksum chains)",
      cmpRowChainsGain: "51 fewer chains",
      cmpRowGuard: "Anti-Advancement Defense",
      cmpRowGuardV1: "3 checksum chains (w = 16)",
      cmpRowGuardV2: (ctr) => `4B grinding ctr = ${ctr} (SWN = 2040)`,
      cmpRowGuardGain: "0 checksum bytes",
      cmpRowHash: "Chain Hash & Root Merge",
      cmpRowHashV1: "Robust 3 SHA-256 / step + L-tree",
      cmpRowHashV2: "Simple precomputed 1 SHA-256 / step + flat",
      cmpRowHashGain: "No bitmasks or L-tree",
      cmpRowSha: "Est. SHA-256 Calls (This Digest)",
      cmpRowShaCount: (n) => `${n}`,
      cmpRowShaLess: (p) => `${p}% fewer`,
      cmpRowShaMore: (d) => `+${d} calls (lighter per step)`,
      cmpRowCycles: "Measured CKB-VM Cycles (1-in)",
      cmpRowCyclesGain: "~33% - 45% fewer cycles",
    },
    guard: {
      sectionTitle: "WOOV Mobile Guard (Single-Active Arbiter & Shadow Backup)",
      sectionSub:
        "Air-gapped static QR + 6-digit HMAC confirmation codes. Your phone holds zero passwords and zero plaintext keys while preventing forgotten backups and cross-device WOTS double-signing.",
      deviceNameLabel: "This PC Name",
      saveNameBtn: "Save Name",
      deviceIdLabel: "Machine ID",
      revisionLabel: "Guard Revision",
      pendingBackupsLabel: "Pending Backups",
      unsyncedBurnsLabel: "Unsynced Burns",
      pairBtn: "Pair Mobile Guard",
      repairBtn: "Re-Pair Phone",
      handoverBtn: "Handover to This PC",
      resyncBtn: "Resync Guard",
      openCompanionBtn: "Open Mobile Guard",
      lostPhoneBtn: "Lost Phone Recovery",
      companionUrlHint: "Open ?mode=guard on your phone or browser tab",
      handoverBanner:
        "Mobile Guard Handover required — this PC imported a guarded .woov backup. Scan the Handover QR on your paired phone before creating or signing vaults.",
      resyncBanner:
        "Keystore passphrase was rotated — re-pair / resync Mobile Guard in Settings so your phone holds the new KDF salt before creating or signing vaults.",
      recoveryBanner:
        "Lost-phone recovery pairing is pending — finish scanning the new PAIR QR on your replacement phone before creating or signing vaults.",
      resumeRecoveryBtn: "Resume Recovery Pairing",
      chainSyncRequiredErr:
        "Unable to sync on-chain history right now. Connect to a live CKB RPC node and retry before resetting Mobile Guard.",
      pendingBackupBanner: (i) =>
        `Vault #${i} is locked for receiving until its encrypted shadow backup is confirmed on Mobile Guard.`,
      completeBackupBtn: "Complete Shadow Backup",
      receiveLockedHint: "Confirm Mobile Guard backup before copying address or receiving funds",
      syncBurnBtn: "Sync Burn Receipt",
      retryBroadcastBtn: "Retry Broadcast (Frozen Signed Tx)",
      retryBroadcastSub:
        "Vault key was erased after signing, but broadcast did not finish. Retry using the frozen signed transaction — zero re-signing.",
      modalPairTitle: "Pair WOOV Mobile Guard",
      modalPairSubInline:
        "Scan this QR with WOOV Mobile Guard (includes compact encrypted base .woov snapshot), then enter the 6-digit PAIR code shown on your phone.",
      modalPairSubExternal:
        "Your keystore exceeds inline QR capacity. Export your .woov file and attach it on your phone when scanning this QR, then enter the 6-digit PAIR code.",
      modalBackupTitle: (i) => `Mandatory Shadow Backup · Vault #${i}`,
      modalBackupSub:
        "Scan with Mobile Guard to store this vault's ~180 B encrypted backup patch, then enter the 6-digit BACKUP code to unlock Receive.",
      modalBurnTitle: (i) => `Sync Burn Receipt · Vault #${i}`,
      modalBurnSub:
        "Scan on Mobile Guard to wipe this burned vault's shadow ciphertext and archive its public burn receipt, then enter the 6-digit BURN code.",
      modalHandoverTitle: "Handover Active PC to This Machine",
      modalHandoverSub:
        "Scan this Handover QR on your paired Mobile Guard phone to deactivate your old PC and bind this machine, then enter the 6-digit HANDOVER code.",
      codeInputLabel: "6-Digit Confirmation Code from Phone",
      codeInputPlaceholder: "e.g. 123 456",
      confirmCodeBtn: "Verify 6-Digit Code",
      copyUriBtn: "Copy Guard URI",
      skipForNowBtn: "Skip for Now",
      sendApproveTitle: "Mobile Guard Sign Approval (Mandatory)",
      sendApproveSub:
        "Scan with your paired phone to verify this single-spend digest and obtain the 6-digit APPROVE code.",
      sendApproveInputPlaceholder: "Enter 6-digit APPROVE code",
      sendApproveRequiredHint: "Enter the 6-digit APPROVE code from your paired phone to unlock signing.",
      lostPhoneTitle: "Disaster Recovery — Lost or Broken Phone",
      lostPhoneWarn:
        "Only perform this ritual on your LATEST primary PC. Resetting on an outdated PC could cause you to forget newer vaults or reuse stale state.",
      lostPhoneVerifyChainBtn: "Sync On-Chain History Now",
      lostPhoneChainVerified: (tip) => `Chain history synced at tip #${tip}`,
      lostPhoneMetaDevice: "This Machine",
      lostPhoneMetaRev: "Local Revision",
      lostPhoneMetaVaults: "Total Vaults",
      lostPhoneMetaLatest: "Latest Vault Created",
      lostPhoneCheckbox:
        "I verified on-chain history and confirm this PC holds my latest primary WOOV keystore.",
      lostPhonePassLabel: "Current Keystore Passphrase",
      lostPhoneConfirmBtn: "Verify Passphrase & Generate New Pair QR",
      pairConfirmedOk: "WOOV Mobile Guard paired and active on this PC",
      backupConfirmedOk: (i) => `Vault #${i} shadow backup confirmed — Receive unlocked`,
      burnSyncedOk: (i) => `Vault #${i} burn receipt synced to Mobile Guard`,
      handoverConfirmedOk: "Mobile Guard handover completed — this PC is now active",
      deviceNameSavedOk: "Device name updated",
      retryBroadcastOk: (st, hash) => `Frozen signed tx rebroadcast (${st}): ${hash}`,
      exportBaseFirstBtn: "Export .woov File",
    },
    mobile: {
      title: "WOOV Mobile Guard",
      subtitle: "Single-Active WOTS Arbiter · Encrypted Shadow Backup",
      backToDesktop: "Desktop Wallet",
      statusPaired: "Paired",
      statusUnpaired: "Not Paired",
      activePc: "Active PC",
      noActivePc: "No paired desktop yet",
      statPatches: "Patches",
      statApproved: "Approved",
      statBurned: "Burned",
      saveShadowBtn: "Save .woov Shadow Backup",
      saveShadowUnsaved: (n) => `${n} unsaved`,
      itpWarning:
        "Browser storage can be cleared by iOS Safari (ITP). Save your latest .woov shadow backup file to Files / iCloud Drive after updates.",
      attachBaseBtn: "Attach Base .woov",
      exportStateBtn: "Export Guard State",
      importStateBtn: "Import Guard State",
      resetGuardBtn: "Reset Guard",
      scannerTitle: "Scan Desktop QR",
      startCameraBtn: "Open Camera",
      stopCameraBtn: "Stop Camera",
      scanPhotoBtn: "Scan Photo",
      pastePlaceholder: "Or paste woov://guard/... URI directly",
      processUriBtn: "Process URI",
      cameraError: (e) => `Camera unavailable: ${e}. Use Scan Photo or paste URI below.`,
      noQrInPhoto: "No QR code detected in that image.",
      codeCardTitle: (d) => `${d} Confirmation Code`,
      codeCardHint: "Type these 6 digits into WOOV Desktop to complete this step.",
      dismissBtn: "Done",
      pairTitle: "Pair New Desktop PC",
      pairInlineOk: "Compact encrypted base .woov included inside QR.",
      pairNeedBase:
        "Base .woov omitted from QR due to size. Attach the exported .woov file from your desktop (digest verified locally).",
      pairBaseMatched: "Attached base .woov digest verified!",
      pairBaseMismatch: "Attached .woov file does NOT match the QR keystore digest!",
      pairConfirmBtn: "Bind PC & Show PAIR Code",
      backupTitle: (i) => `Encrypted Shadow Backup · Vault #${i}`,
      backupIdempotentNote:
        "Idempotent retry: this exact vault patch is already saved. Re-issuing matching BACKUP code.",
      backupConfirmBtn: "Save Encrypted Patch & Show Code",
      approveTitle: (i) => `Approve One-Time Sign · Vault #${i}`,
      approveIdempotentNote:
        "Idempotent retry: identical sighash digest already approved for this vault. Re-displaying same 6-digit APPROVE code.",
      approveConfirmBtn: "Approve One-Time Sign",
      approveWarn:
        "Once approved, this vault is permanently locked to this exact sighash digest. Any different transaction for this vault will be hard-blocked.",
      blockInactiveTitle: "INACTIVE DEVICE BLOCKED",
      blockInactiveDesc: (inc, act) =>
        `Request came from ${inc}, but this Mobile Guard is locked to active PC ${act}. No approval code can be issued.`,
      blockDoubleSignTitle: "CRITICAL WOTS DOUBLE-SIGN BLOCKED",
      blockDoubleSignDesc: (prev, next) =>
        `This vault was already approved for digest ${prev}, but this request asks to sign a DIFFERENT digest ${next}. Signing twice leaks WOTS private hash chains!`,
      blockStaleHandoverTitle: "STALE BACKUP HANDOVER BLOCKED",
      blockStaleHandoverDesc: (inc, ph) =>
        `Incoming PC revision (v${inc}) is older than this phone's revision (v${ph}). Export the latest .woov from this phone first.`,
      blockHandoverRevWindowTitle: "FORGED HANDOVER REVISION BLOCKED",
      blockHandoverRevWindowDesc: (inc, ph) =>
        `Incoming PC revision (v${inc}) exceeds the permitted handover window above phone revision (v${ph}). Refusing handover.`,
      blockHandoverSamePcTitle: "HANDOVER REQUIRES A DIFFERENT PC",
      blockHandoverSamePcDesc:
        "Incoming machine ID matches the already-active PC. Handover is only for migrating to a replacement PC.",
      blockHandoverUnpairedTitle: "NO ACTIVE PC TO HAND OVER FROM",
      blockHandoverUnpairedDesc:
        "This Mobile Guard is not paired yet. Use PAIR from your primary PC instead of HANDOVER.",
      blockPairOtherPcTitle: "ALREADY PAIRED TO ANOTHER PC — USE HANDOVER",
      blockPairOtherPcDesc: (inc, act) =>
        `This phone is already bound to active PC ${act} and refuses ordinary PAIR from ${inc}. To replace a PC, export .woov and run HANDOVER instead.`,
      blockStalePairTitle: "STALE PAIR REVISION BLOCKED",
      blockStalePairDesc: (inc, ph) =>
        `Incoming PAIR revision (v${inc}) is older than this phone's revision (v${ph}). Refusing downgrade.`,
      blockUnauthenticatedQrTitle: "UNAUTHENTICATED OR FORGED QR BLOCKED",
      blockUnauthenticatedQrDesc:
        "The QR origin HMAC authentication tag is missing or invalid for the active PC's pairing secret. This QR may have been forged or tampered with.",
      blockUnbroadcastBurnTitle: "UNBROADCAST BURN SYNC BLOCKED",
      blockUnbroadcastBurnDesc:
        "This burn receipt is marked broadcastCompleted=false. Do not wipe the shadow backup until desktop finishes broadcasting the frozen signed transaction.",
      blockConflictingBackupTitle: "CONFLICTING VAULT PATCH BLOCKED",
      blockConflictingBackupDesc:
        "A different encrypted vault patch already exists for this lock_args or (variant, index). Refusing to overwrite shadow backup history.",
      blockSaltMismatchTitle: "KEYSTORE KDF SALT MISMATCH",
      blockSaltMismatchDesc:
        "Incoming patch uses a different keystore KDF salt (passphrase was rotated or wrong wallet). Re-pair first.",
      burnTitle: (i) => `Sync Burn Receipt · Vault #${i}`,
      burnConfirmBtn: "Wipe Shadow Patch & Archive Receipt",
      handoverTitle: "Switch Active Desktop PC (Handover)",
      handoverWarn: (oldName, newName) =>
        `Deactivate "${oldName}" and transfer single-active signing authority to "${newName}".`,
      handoverConfirmBtn: "Confirm Handover & Show Code",
      savedShadowOk: (f) => `Downloaded shadow backup: ${f}`,
      stateImportedOk: "Imported Mobile Guard state",
      stateExportedOk: "Exported Mobile Guard state JSON",
      guardResetOk: "Mobile Guard state cleared",
      baseAttachedOk: "Base .woov envelope attached",
    },
  },
  zh: {
    common: {
      copy: "复制",
      copied: "已复制",
      close: "关闭",
      clear: "清除",
      testnetShort: "Testnet",
      devnetShort: "Devnet",
      testnetFull: "Pudge Testnet",
      devnetFull: "Local Devnet",
      previewTag: "预览",
      confirmed: "已确认",
    },
    nav: {
      mainNavAria: "主导航",
      assets: "资产",
      principle: "原理",
      settings: "设置",
      vaultsTitle: "一次性保险库",
      createVaultAria: "新建一次性保险库",
      switchNetworkTitle: "切换网络（Testnet / Devnet）",
      refreshStatusTitle: "刷新状态",
      switchToLight: "浅色外观",
      switchToDark: "深色外观",
      languageSwitchTitle: "切换界面语言（EN / 中文）",
      lockVaultTitle: "锁定 WOOV 密钥库",
    },
    auth: {
      brandSubtitle: "WOOV · WOTS One-Off Vault 抗量子一次性金库",
      securityBadge: "Argon2id + AES-256-GCM · Rust 纯后端隔离 · 真·密码学销毁",
      tabCreate: "创建密钥库",
      tabUnlock: "解锁金库",
      tabImport: "导入 .woov 备份",
      createTitle: "为 WOOV 设置加密保护密码",
      createSub:
        "所有一次性私钥以独立随机数生成并用 Argon2id + AES-256-GCM 加密存盘（~/.woov/keystore.enc，权限 0600），绝不进入前端 WebView；签发即从加密库物理擦除。",
      unlockTitle: "解锁 WOOV 加密密钥库",
      unlockSub:
        "输入密码，仅在 Rust 后端内存中解密可用签名密钥（已禁用 core dump，签完即 zeroize 清零）。",
      importTitle: "恢复加密 .woov 密钥库备份",
      importSub: "选择或粘贴加密的 `.woov` 备份文件，并输入对应的解密密码。",
      passphraseLabel: "金库密码（至少 8 位）",
      passphrasePlaceholder: "请输入高强度密码...",
      confirmLabel: "确认密码",
      confirmPlaceholder: "再次输入密码...",
      createBtn: "创建加密密钥库",
      unlockBtn: "解锁进入 WOOV",
      backupFileLabel: "加密 .woov 备份",
      chooseFileBtn: "选择 .woov 文件",
      backupPastePlaceholder: '粘贴加密 `.woov` JSON 备份（`"format": "woov-keystore"`）...',
      importBtn: "验证解密并恢复",
      passphraseTooShort: "密码长度至少需要 8 位字符",
      passphraseMismatch: "两次输入的密码不一致",
      missingBackupErr: "请先选择或粘贴加密的 .woov 备份内容",
      creatingBusy: "正在派生 Argon2id 密钥并创建加密库...",
      unlockingBusy: "正在校验密码并解密密钥库...",
      importingBusy: "正在验证并恢复加密 .woov 备份...",
      createdOk: "已创建加密 WOOV 密钥库",
      unlockedOk: "WOOV 密钥库已解锁",
      importedOk: "已解密并恢复 .woov 备份",
      lockedOk: "WOOV 已锁定，内存密钥已 zeroize 清零",
    },
    badge: {
      funded: "可用",
      unused: "待注资",
      pending: "确认中",
      burned: "已归档",
      keyErased: "私钥已擦除",
      pendingBackup: "待备份",
      guardPaired: "已受护",
      guardUnpaired: "未配对",
      handoverRequired: "需交接",
      resyncRequired: "需重同步",
      recoveryPending: "待完成恢复",
    },
    hero: {
      vaultName: (i) => `保险库 #${i}`,
      unusedSub: "全新一次性量子地址 · 尚未接收资金",
      fundedSub: (cells) => `${cells} 个 Live Cell · 一次性私钥仅允许扫空 1 次`,
      burnedPendingSub: "已签发且私钥已从加密库物理擦除 · 确认中（支持 RBF 提费）",
      burnedConfirmedSub: "已签发且私钥已从加密库物理擦除 · 资金已转出",
      send: "发送",
      receive: "收款",
      speedUp: "加速交易",
      howItWorks: "查看原理",
    },
    tabs: {
      assets: "资产",
      allVaults: (n) => `全部保险库 (${n})`,
      activity: (n) => `交易记录 (${n})`,
    },
    home: {
      liveCellsCount: (n) => `${n} Live Cell`,
      noAssetsTitle: "尚未收到任何资产",
      noAssetsSub: "点击「收款」获取二维码，通过 Pudge 水龙头或外部钱包向该地址转入测试币。",
      getReceiveAddr: "获取收款地址",
      oneOffSweep: "一次性 Sweep 转出",
      bumpedCount: (n) => `已加速 ${n} 次`,
      speedUpBtn: "加速",
      explorerLink: "浏览器",
      vaultIsolationNote: "每个一次性保险库仅限签名转出 1 次，安全隔离不复用。",
      createVaultBtn: "新建一次性保险库",
      noActivity: "当前暂无已签发的交易记录",
      inspectChainsLink: "链图",
      loadingVaults: "正在载入保险库...",
    },
    principle: {
      title: "抗量子哈希链原理透视",
      subtitle: "点选下方任意一条链，直观查看私钥签名步数与 CKB-VM 链上恢复验签过程。",
      signedTag: " (实签)",
      computing: "正在计算双版本哈希链映射...",
    },
    settings: {
      title: "钱包与协议设置",
      networkTitle: "网络环境",
      networkSub: "切换 CKB Pudge Testnet 公网与本地 offckb Devnet",
      protocolTitle: "Lock 协议版本",
      protocolSub: "Testnet 主力部署 v2 Type ID；Devnet 可对比 v1",
      codeHashTitle: "合约 Type ID code_hash",
      deployTxLink: "部署交易",
      appearanceTitle: "外观模式",
      appearanceSub: "支持高对比哑光深色与清爽浅色模式",
      dark: "深色",
      light: "浅色",
      languageTitle: "界面语言 / Language",
      languageSub: "切换中英文界面（默认英文）",
      langEnglish: "English",
      langChinese: "中文",
      feePayerTitle: "可选外部手续费代付私钥（仅内存）",
      feePayerSub:
        "仅在使用 Partial Sighash (0x01) 免重签加速时填写自有 Secp256k1 私钥；留空即默认由保险库自付手续费。",
      feePayerPlaceholder: "0x...（可选，留空即可独立运行）",
      feePayerConfigured: (addr) => `当前地址：${addr}`,
      feePayerNotConfigured: "未配置（默认使用独立自付模式 All 0x00）",
      keystoreTitle: "Per-Vault 加密密钥库与物理销毁",
      keystoreSub: (active, burned) =>
        `Argon2id + AES-256-GCM (0600) · ${active} 把可用密钥，${burned} 把已物理擦除`,
      keystoreCipher: "AES-256-GCM + zeroize",
      exportBackupBtn: "导出 .woov 备份",
      importBackupBtn: "导入 .woov",
      lockNowBtn: "立即锁定",
      changePassTitle: "修改密钥库密码",
      changePassSub: "生成全新 Argon2id 盐值与 AES-GCM 随机数重新加密 ~/.woov/keystore.enc",
      currPassPlaceholder: "当前密码",
      newPassPlaceholder: "新密码（至少 8 位）",
      confirmPassPlaceholder: "确认新密码",
      changePassBtn: "更新密码",
      importModalTitle: "导入加密 .woov 备份",
      importModalSub: "将先使用备份密码验证解密完整性，通过后原子覆盖本地密钥库。",
    },
    receive: {
      dialogAria: "收款地址",
      title: (i) => `收款 · 保险库 #${i}`,
      networkHint: (net) => `仅接收 Nervos CKB (${net}) · 一次性抗量子地址`,
      copyAddress: "复制收款地址",
      faucetLink: "Pudge 水龙头领币",
    },
    send: {
      dialogAria: "发送交易",
      titleForm: (i) => `发送 · 保险库 #${i}`,
      titleConfirm: "交易签名确认（SignGuard）",
      amountLabel: "全部转出金额（一次性地址禁止拆分找零）",
      fullSweepBadge: "全额 Sweep",
      destLabel: "收款地址",
      feeModeLabel: "矿工费与签名模式",
      selfPaidTitle: "保险库自付（推荐）",
      selfPaidSub: "RFC 446 0x00 · 独立运行无需额外私钥",
      partialTitle: "外部代付（支持加速）",
      partialSub: "Partial 0x01 · 支持免重签 RBF",
      partialFeeMissingNotice:
        "Partial Sighash 模式需要您自己在「设置」中填写外部 Secp256k1 手续费代付私钥（仅存内存）。",
      goToSettings: "前往设置填写",
      initFeeLabel: "初始矿工费 (shannons)",
      feeLowLabel: "低 2,000（可测加速）",
      feeStdLabel: "标准 50,000",
      feeFastLabel: "快 500,000",
      nextBtn: "下一步",
      backBtn: "返回修改",
      holdToSignIdle: "按住 1.2 秒确认单次签名",
      holdToSignHolding: "继续按住，即将签署...",
      receiptAmount: "转出金额",
      receiptRecipient: "收款方",
      receiptFee: "矿工费",
      receiptFeeSponsor: (s) => `外部代付 (${s.toLocaleString()} shannons)`,
      receiptFeeVault: (ckb) => `${ckb} CKB (Vault 扣除)`,
      receiptScheme: "签名格式",
      receiptDigest: "签名摘要",
      burnWarning: (i) => `签名并广播后，保险库 #${i} 私钥将永久失效，无法再次使用。`,
    },
    speedup: {
      dialogAria: "加速交易",
      title: "加速交易（免重签 RBF）",
      desc: (bytes) =>
        `直接复用已冻结的 ${bytes} B WOTS 签名，仅更换外部代付输入手续费覆盖内存池旧交易，不触碰 WOTS 私钥。`,
      currentTx: "当前交易",
      currentFee: "当前手续费",
      frozenSig: "已冻结签名",
      frozenSigVal: (bytes, bumps) => `${bytes} B (已加速 ${bumps} 次)`,
      newFeeLabel: "选择新矿工费 (shannons)",
      fastPreset: "极速",
      feeMissingNotice:
        "免重签 RBF 提费需要您在「设置」中配置自有 Secp256k1 代付私钥（仅存内存）。",
      confirmBtn: "确认免重签加速广播",
    },
    messages: {
      connecting: (net) => `正在连接 ${net}...`,
      syncPreviewOk: (tip) => `已同步最新链上视图 (Tip #${tip})`,
      syncingChain: "正在同步链上状态...",
      creatingVault: "正在生成独立随机 One-Off 保险库...",
      createdVaultOk: (i) => `已新建独立随机保险库 #${i}`,
      enterDestErr: "请先输入收款地址",
      preparingTx: "正在构造交易与签名摘要...",
      vaultBurnedErr: "保险库已归档，拒绝二次签名。",
      minInitFeeErr: "初始手续费需至少 1,000 shannons",
      partialKeyMissingErr: "使用 Partial Sighash 前，请先在设置中填写外部代付私钥。",
      signingAndBurning: (i) => `正在签署并锁定销毁保险库 #${i}...`,
      broadcastingPartial: "正在使用外部代付私钥广播 Partial Sighash 交易...",
      waitingCommit: "正在估算 Cycles 并等待链上确认...",
      broadcastPreviewPartialOk: (bytes) =>
        `已签发并冻结 ${bytes} B 签名，交易确认中（支持随时免重签加速）`,
      broadcastPreviewCommittedOk: (hash) => `转出交易已签名并上链确认：${hash}`,
      broadcastOk: (st, hash, cycles) => `交易已广播 (${st})：${hash}（${cycles} cycles）`,
      newFeeTooLowErr: (nextFee, currFee) =>
        `新矿工费 (${nextFee} shannons) 必须高于当前 (${currFee} shannons)`,
      missingPartialPayloadErr: "缺少已冻结的 Partial Sighash 载荷，无法加速。",
      previewBumpOk: (st, bytes, fee) =>
        `交易加速成功 (${st})！复用同一份 ${bytes} B 冻结签名，矿工费提升至 ${fee} shannons。`,
      bumpingFeeBusy: (fee) => `正在复用冻结签名将矿工费提升至 ${fee} shannons...`,
      bumpSuccessOk: (st, hash, cycles) => `交易加速成功 (${st})：${hash}（${cycles} cycles）`,
      backupExportedOk: (filename) => `已导出加密备份：${filename}`,
      changingPassBusy: "正在使用新 Argon2id 密码重新加密密钥库...",
      passChangedOk: "密钥库密码已更新",
    },
    inspector: {
      title: "WOTS 透明验签面板",
      subtitleV2:
        "不需要背公式：选下面任意一条链，看懂“私钥只走前半段、链上 VM 补完后半段”就知道为什么不能伪造。",
      subtitleV1:
        "RFC 8391 标准教学基线：64 条 4-bit 消息链 + 3 条 Checksum 校验链，与 v2 同摘要可随时切换对照。",
      subtitleCompare:
        "对同一笔交易 32B 消息摘要，直接对比 v1 标准基线与 v2 极简剪枝的体积、哈希开销与真实 cycles。",
      tablistAria: "Inspector View",
      tabV2: "v2 WOTS+C (16 链)",
      tabV1: "v1 RFC 8391 (67 链)",
      tabCompare: "v1 vs v2 对比",
      measuredCycles: (cycles) => `实测 ${cycles} cycles`,
      stepsAria: "签名与链上验签全流程",
      step1Title: "交易摘要 (32 B)",
      step1SubPartial: "Partial 0x01（只锁 Input + Output[0]）",
      step1SubAll: "RFC 446（锁定整笔交易）",
      step2TitleV2: (ctr) => `枚举微调 (ctr = ${ctr})`,
      step2TitleV1: (csum) => `拆链 + 校验和 (${csum})`,
      step2ValV2: "16 条链步数和锁定 2,040",
      step2ValV1: "64 消息链 + 3 Checksum 链",
      step2SubV2: "总和守恒，无需 Checksum 链",
      step2SubV1: (csum) => `校验和 ${csum} / 960 防往前推`,
      step3Title: (b) => `封装见证 (${b} B)`,
      step3ValV2: (p) => `${p ? "1B+" : ""}32B 盐 + 4B ctr + 16 项`,
      step3ValV1: (p) => `${p ? "1B+" : ""}32B 种子 + 67 项`,
      step3Sub: "写入交易 Witness 发送给矿工",
      step4Title: "CKB-VM 链上核对",
      step4Val: (h) => `匹配 ${h}`,
      step4Sub: (s) => `VM 补跑剩余 ${s} 步恢复公钥`,
      microAria: "单链放大镜",
      microLabelV1Csum: (c, f) => `校验链 C${c} (#${f})`,
      microLabelV1Msg: (i) => `消息链 #${i}`,
      microLabelV2: (i) => `字节链 #${i}`,
      microTitle: "单链放大镜：签名怎么走，链上怎么验？",
      microStepSummary: (d, m) => `签名止步第 ${d} 步 / 链长 ${m} 步`,
      skOrigin: "私钥起点",
      skOriginSub: "第 0 步 · 仅本地可见",
      walletHashProgress: (d) => `钱包本地哈希 ${d} 次 →`,
      vmRecoverProgress: (r) => `链上 CKB-VM 补跑 ${r} 次 →`,
      sigTag: (i, d) => `sig[${i}] · 第 ${d} 步`,
      directionHint: "哈希单向前进 (→ 极快，← 无法倒推)",
      pkTarget: "公钥终点",
      pkTargetSub: (m) => `第 ${m} 步 · 汇总核对 lock.args`,
      whyNoForgeTitle: "为什么没法伪造？为什么只签一次？",
      whyNoForgeV2:
        "单向哈希只能从左往右算，拿到 sig 后黑客可以继续往前推，但绝对算不出更靠左的节点。v2 把 16 条链步数之和死死锁在 2,040：任何新消息若把某条链的签名步数改大，必有另一条链步数变小（需要倒推哈希），因此绝对伪造不出来；但如果同一把私钥对两笔不同交易签名，暴露出的两条更早节点会打破这一防线——所以必须用完即焚。",
      whyNoForgeV1: (csum) =>
        `单向哈希只能往前算、不能倒推。RFC 8391 额外附带 3 条校验链记录剩余步数之和（当前为 ${csum}）：任何人把某个消息位往后推，校验和必然减小（需要倒推校验链上的哈希），因此无法伪造；同一把私钥同样绝不能签发第二笔交易。`,
      matrixPrompt: "点击下方任意一条链，在上方放大镜中透视它的签名步数与补跑计算：",
      legendSign: "钱包签名 (0 → d)",
      legendRecover: (m) => `链上补跑 (d → ${m})`,
      legendCsum: "Checksum 校验链",
      chainTooltipV2: (i, d, r) => `链 #${i}: 签名推进 ${d} 步，链上补跑 ${r} 步`,
      chainRecoverSub: (r) => `补跑 +${r} 步`,
      chainTooltipV1Msg: (i, d, r) => `消息链 #${i}: 签名推进 ${d} 步，链上补跑 ${r} 步`,
      chainTooltipV1Csum: (i, d, r) => `Checksum 链 C${i}: 签名推进 ${d} 步，链上补跑 ${r} 步`,
      cmpV1Bar: "v1 RFC 8391 Witness",
      cmpV2Bar: "v2 WOTS+C Witness",
      cmpSmaller: (r) => `缩小 ${r}×`,
      cmpColMetric: "对比维度",
      cmpColV1: "v1：RFC 8391 WOTS+",
      cmpColV2: "v2：One-Off WOTS+C (推荐)",
      cmpColGain: "优化收益",
      cmpRowSize: "Witness 锁定载荷大小",
      cmpRowSizeV1: (b) => `${b} B`,
      cmpRowSizeV2: (b) => `${b} B`,
      cmpRowChains: "哈希链总数",
      cmpRowChainsV1: "67 条（64 + 3 Checksum）",
      cmpRowChainsV2: "16 条（无 Checksum 链）",
      cmpRowChainsGain: "减少 51 条链",
      cmpRowGuard: "防向前推进篡改",
      cmpRowGuardV1: "3 条 Checksum 链（w = 16）",
      cmpRowGuardV2: (ctr) => `4B Grinding ctr = ${ctr}（SWN = 2040）`,
      cmpRowGuardGain: "零 Checksum 字节",
      cmpRowHash: "单步哈希与根压缩",
      cmpRowHashV1: "Robust 3 SHA-256 / 步 + L-tree",
      cmpRowHashV2: "Simple 预热 1 SHA-256 / 步 + 扁平压缩",
      cmpRowHashGain: "消去 Bitmask 与 L-tree",
      cmpRowSha: "本次摘要预估 SHA-256",
      cmpRowShaCount: (n) => `${n} 次`,
      cmpRowShaLess: (p) => `减少 ${p}%`,
      cmpRowShaMore: (d) => `+${d} 次 (单步更轻，cycles 仍低)`,
      cmpRowCycles: "实测 CKB-VM Cycles（单输入）",
      cmpRowCyclesGain: "节省约 33% ~ 45% Cycles",
    },
    guard: {
      sectionTitle: "WOOV Mobile Guard（手机单活裁判 + 加密影子备份）",
      sectionSub:
        "纯单向静态二维码 + 6 位 HMAC 确认码，无视一切网络与防火墙。手机零密码、零明文私钥，彻底防遗忘备份与跨设备 WOTS 双签。",
      deviceNameLabel: "本机名称",
      saveNameBtn: "保存名称",
      deviceIdLabel: "本机 ID",
      revisionLabel: "同步版本",
      pendingBackupsLabel: "待确认备份",
      unsyncedBurnsLabel: "待同步烧毁",
      pairBtn: "配对 Mobile Guard",
      repairBtn: "重新配对手机",
      handoverBtn: "交接为主力电脑",
      resyncBtn: "重新同步手机",
      openCompanionBtn: "打开手机裁判端",
      lostPhoneBtn: "手机丢失灾难恢复",
      companionUrlHint: "在手机或新标签页打开 ?mode=guard",
      handoverBanner:
        "需要完成 Mobile Guard 换机交接：本机导入了受护的 .woov 备份，请先用已配对手机扫描「交接二维码」激活本机，再新建或签发交易。",
      resyncBanner:
        "检测到密钥库密码已变更：请先前往设置重新同步 Mobile Guard，确保手机端保存最新 KDF 盐值后再新建或签发。",
      recoveryBanner:
        "手机丢失恢复尚未完成：请先用新手机扫描配对二维码并回填 6 位确认码，完成前禁止新建或签发保险库。",
      resumeRecoveryBtn: "继续恢复配对",
      chainSyncRequiredErr: "无法连接 CKB 节点同步链上历史，请确保节点在线并重试后再执行重置。",
      pendingBackupBanner: (i) =>
        `保险库 #${i} 尚未在 Mobile Guard 确认加密影子备份，收款地址已锁定。`,
      completeBackupBtn: "立即完成影子备份",
      receiveLockedHint: "请先通过 Mobile Guard 确认影子备份后再获取收款地址",
      syncBurnBtn: "同步烧毁回执",
      retryBroadcastBtn: "重试广播（复用已签交易）",
      retryBroadcastSub:
        "私钥已在签发后物理擦除，但广播尚未完成。点击即可原封不动重推广播，绝不触发二次签名。",
      modalPairTitle: "配对 WOOV Mobile Guard",
      modalPairSubInline:
        "用手机裁判端扫描下方二维码（已内嵌精简加密 .woov 底座），再输入手机显示的 6 位 PAIR 确认码。",
      modalPairSubExternal:
        "当前密钥库超出单张二维码内嵌上限，请先导出 .woov 文件并在手机扫码时附加该文件，然后输入 6 位 PAIR 确认码。",
      modalBackupTitle: (i) => `强制影子备份 · 保险库 #${i}`,
      modalBackupSub:
        "用 Mobile Guard 扫描此二维码保存约 180 B 的单库加密增量备份，输入手机显示的 6 位 BACKUP 确认码后自动解锁收款。",
      modalBurnTitle: (i) => `同步烧毁回执 · 保险库 #${i}`,
      modalBurnSub:
        "用 Mobile Guard 扫描以抹除手机端影子密文并归档公开烧毁回执，输入 6 位 BURN 确认码完成同步。",
      modalHandoverTitle: "交接活跃主机权限至本机",
      modalHandoverSub:
        "用原已配对的 Mobile Guard 手机扫描下方交接二维码，使旧电脑失效并绑定本机，再输入 6 位 HANDOVER 确认码。",
      codeInputLabel: "输入手机显示的 6 位确认码",
      codeInputPlaceholder: "例如 123 456",
      confirmCodeBtn: "校验 6 位确认码",
      copyUriBtn: "复制 Guard URI",
      skipForNowBtn: "暂不同步",
      sendApproveTitle: "Mobile Guard 签发审批（强制）",
      sendApproveSub: "请用已配对手机扫描下方审批二维码核对摘要，并输入 6 位 APPROVE 确认码。",
      sendApproveInputPlaceholder: "输入手机 6 位 APPROVE 码",
      sendApproveRequiredHint: "输入手机端 6 位 APPROVE 确认码后方可解锁长按签发。",
      lostPhoneTitle: "灾难恢复 — 手机丢失或损毁",
      lostPhoneWarn:
        "仅可在您最后使用的主力电脑上执行此操作！在停留在旧状态的电脑上重置可能导致遗忘后续新建保险库。",
      lostPhoneVerifyChainBtn: "立即同步核对链上历史",
      lostPhoneChainVerified: (tip) => `已同步最新链上历史 (Tip #${tip})`,
      lostPhoneMetaDevice: "本机名称",
      lostPhoneMetaRev: "本机版本号",
      lostPhoneMetaVaults: "保险库总数",
      lostPhoneMetaLatest: "最近创建时间",
      lostPhoneCheckbox: "我已核对链上历史，并确认这台电脑是我最后使用过的主力 WOOV 密钥库。",
      lostPhonePassLabel: "当前密钥库密码",
      lostPhoneConfirmBtn: "校验密码并生成新配对二维码",
      pairConfirmedOk: "WOOV Mobile Guard 配对成功，单活保护已激活",
      backupConfirmedOk: (i) => `保险库 #${i} 影子备份已确认，收款地址已解锁`,
      burnSyncedOk: (i) => `保险库 #${i} 烧毁回执已同步至手机`,
      handoverConfirmedOk: "换机交接成功，本机已成为唯一活跃主机",
      deviceNameSavedOk: "本机名称已更新",
      retryBroadcastOk: (st, hash) => `已使用冻结签名重推广播 (${st})：${hash}`,
      exportBaseFirstBtn: "导出 .woov 文件",
    },
    mobile: {
      title: "WOOV Mobile Guard",
      subtitle: "单活签发裁判 · 加密影子备份",
      backToDesktop: "返回桌面端",
      statusPaired: "已配对",
      statusUnpaired: "未配对",
      activePc: "当前活跃主机",
      noActivePc: "尚未绑定主力电脑",
      statPatches: "增量备份",
      statApproved: "已批签名",
      statBurned: "已归档",
      saveShadowBtn: "保存 .woov 影子备份",
      saveShadowUnsaved: (n) => `${n} 项未落盘`,
      itpWarning:
        "iOS Safari 浏览器存储存在被系统回收风险（ITP）。每次同步后请点击保存最新 .woov 影子备份到「文件 / iCloud Drive」。",
      attachBaseBtn: "附加基础 .woov",
      exportStateBtn: "导出裁判状态",
      importStateBtn: "导入裁判状态",
      resetGuardBtn: "清空重置",
      scannerTitle: "扫描桌面端二维码",
      startCameraBtn: "打开摄像头扫码",
      stopCameraBtn: "停止扫码",
      scanPhotoBtn: "从相册/拍照识别",
      pastePlaceholder: "或直接粘贴 woov://guard/... URI",
      processUriBtn: "解析 URI",
      cameraError: (e) => `无法打开摄像头：${e}。请改用「拍照识别」或粘贴 URI。`,
      noQrInPhoto: "图片中未检测到有效二维码。",
      codeCardTitle: (d) => `${d} 6 位确认码`,
      codeCardHint: "请将以下 6 位数字输入到 WOOV 桌面端完成确认。",
      dismissBtn: "完成",
      pairTitle: "配对新主力电脑",
      pairInlineOk: "二维码已内嵌精简加密基础 .woov 快照。",
      pairNeedBase:
        "密钥库较大，二维码未内嵌基础密文。请先附加桌面端导出的 .woov 文件（手机本地校验摘要）。",
      pairBaseMatched: "已附加的基础 .woov 摘要校验通过！",
      pairBaseMismatch: "附加的 .woov 文件摘要与二维码不匹配！",
      pairConfirmBtn: "绑定主机并显示 PAIR 码",
      backupTitle: (i) => `加密影子备份 · 保险库 #${i}`,
      backupIdempotentNote: "幂等重入：该保险库密文哈希已保存，直接重新显示相同 BACKUP 确认码。",
      backupConfirmBtn: "保存加密增量并显示确认码",
      approveTitle: (i) => `批准单次签发 · 保险库 #${i}`,
      approveIdempotentNote:
        "幂等重入：该保险库此前已批准完全相同的交易摘要，安全重显同一组 APPROVE 确认码。",
      approveConfirmBtn: "批准单次签发",
      approveWarn:
        "批准后，手机将永久把该保险库锁定到当前交易摘要。任何不同摘要的二次请求都会被红牌硬拦截。",
      blockInactiveTitle: "非活跃旧电脑已被拦截",
      blockInactiveDesc: (inc, act) =>
        `请求来自 ${inc}，但当前唯一活跃主机为 ${act}。拒绝签发审批码！`,
      blockDoubleSignTitle: "严重警告：已拦截 WOTS 双签风险",
      blockDoubleSignDesc: (prev, next) =>
        `该保险库此前已批准摘要 ${prev}，而本次请求要求签署不同的摘要 ${next}。重复签名将暴露 WOTS 私钥链！`,
      blockStaleHandoverTitle: "已拦截过期备份交接",
      blockStaleHandoverDesc: (inc, ph) =>
        `新电脑版本 (v${inc}) 低于手机端记录版本 (v${ph})，请先从手机导出最新 .woov 备份给新电脑。`,
      blockHandoverRevWindowTitle: "已拦截异常版本号交接",
      blockHandoverRevWindowDesc: (inc, ph) =>
        `新电脑版本 (v${inc}) 超出手机端当前版本 (v${ph}) 允许的交接窗口，已拒绝交接。`,
      blockHandoverSamePcTitle: "交接仅限新电脑执行",
      blockHandoverSamePcDesc: "新电脑 ID 与当前已活跃主机相同，无需执行换机交接。",
      blockHandoverUnpairedTitle: "当前尚未配对任何主机",
      blockHandoverUnpairedDesc: "手机裁判端尚未配对主力电脑，请先使用 PAIR 流程配对。",
      blockPairOtherPcTitle: "已绑定其他主机 — 请使用换机交接",
      blockPairOtherPcDesc: (inc, act) =>
        `当前手机已锁定主力主机 ${act}，拒绝来自 ${inc} 的普通 PAIR 请求。如需更换电脑，请导出 .woov 并走 HANDOVER 流程。`,
      blockStalePairTitle: "已拦截旧版本配对降级",
      blockStalePairDesc: (inc, ph) =>
        `配对二维码版本 (v${inc}) 低于手机当前版本 (v${ph})，已拒绝降级覆盖。`,
      blockUnauthenticatedQrTitle: "已拦截未认证或被篡改的二维码",
      blockUnauthenticatedQrDesc:
        "二维码来源 HMAC 认证标签缺失或校验失败，该二维码并非当前活跃主机签发或内容已被篡改。",
      blockUnbroadcastBurnTitle: "已拦截未广播交易的烧毁同步",
      blockUnbroadcastBurnDesc:
        "该烧毁回执标记交易尚未完成广播（broadcastCompleted=false）。为防资金死锁，拒绝抹除影子备份，请先在桌面端重试广播。",
      blockConflictingBackupTitle: "已拦截冲突的保险库备份覆盖",
      blockConflictingBackupDesc:
        "该 lock_args 或 (variant, index) 已存在不同内容哈希的加密备份，拒绝覆盖影子备份记录。",
      blockSaltMismatchTitle: "密钥库 KDF 盐值不匹配",
      blockSaltMismatchDesc:
        "该增量备份使用的 KDF 盐值与手机端不符（可能已修改密码或来自其他密钥库），请先重新配对。",
      burnTitle: (i) => `同步烧毁回执 · 保险库 #${i}`,
      burnConfirmBtn: "抹除影子密文并归档回执",
      handoverTitle: "交接活跃主机权限（Handover）",
      handoverWarn: (oldName, newName) =>
        `将使「${oldName}」立即失效，并将唯一活跃主机权限移交至「${newName}」。`,
      handoverConfirmBtn: "确认交接并显示 HANDOVER 码",
      savedShadowOk: (f) => `已保存最新影子备份：${f}`,
      stateImportedOk: "已导入 Mobile Guard 状态",
      stateExportedOk: "已导出 Mobile Guard 状态 JSON",
      guardResetOk: "Mobile Guard 本地状态已清空",
      baseAttachedOk: "已附加基础 .woov 加密信封",
    },
  },
};
