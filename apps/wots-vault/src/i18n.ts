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
    sendApproveReadyHint: string;
    sendApproveConfirmBtn: string;
    sendApproveInvalidCodeErr: string;
    sendApproveRetryQrBtn: string;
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
    companionGuideTitle: string;
    companionUrlLabel: string;
    copyCompanionUrlBtn: string;
    companionWhyNotCamera: string;
    companionStep1: string;
    companionStep2: string;
    companionStep3: string;
    companionStep4: string;
    companionHttpsNote: string;
    qrTooBigTitle: string;
    qrTooBigHint: string;
    qrPanelErrorTitle: string;
    chainSafetyChecking: string;
    chainSafetyWipedWarn: (count: number) => string;
    chainSafetyQuarantinedWarn: (count: number) => string;
    chainSafetyCheckedOk: string;
    chainUnverifiedWarn: string;
    companionUrlUnconfiguredHint: string;
    lanConnectTitle: string;
    lanQrLabel: string;
    lanEntryQrBadge: string;
    lanStep1: string;
    lanStep2: string;
    lanStep3: string;
    lanUrlLabel: string;
    lanManualUrlHint: string;
    lanRefreshBtn: string;
    lanCompactHint: string;
    lanModalToggle: string;
    externalHostingToggle: string;
    restoredChainConfirmBtn: string;
    restoredChainConfirmHint: string;
    restoredChainConfirmedOk: string;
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
    fetchBaseFromPcBtn: string;
    fetchBaseFromPcFailed: string;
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
    storageQuotaFullErr: string;
    storageSaveErr: (detail: string) => string;
    storageQuotaWarn: (usedMb: string, quotaMb: string) => string;
    storageUsageLabel: (usedMb: string) => string;
    storageSelfRescueHint: string;
    insecureContextWarn: string;
    howToUseTitle: string;
    howToUseStep1: string;
    howToUseStep2: string;
    howToUseStep3: string;
    howToUseStep4: string;
    handoverRevAlignNote: (incomingRev: number, nextRev: number) => string;
    undoHandoverBtn: string;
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
      companionUrlHint: "Open this Guide to copy the Mobile Guard page URL for your phone (HTTPS hosting required on phone)",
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
        "Lightweight PAIR QR (compact v2). Pair in 3 steps: (1) Open Mobile Guard on your phone (scan the LAN entry QR below with Camera if not open yet). (2) Scan this PAIR QR inside Mobile Guard and tap 'Fetch Base .woov from PC' over LAN (or attach an exported .woov file via AirDrop/Files). (3) Tap Confirm on phone and enter the 6-digit PAIR code here.",
      modalBackupTitle: (i) => `Mandatory Shadow Backup · Vault #${i}`,
      modalBackupSub:
        "Scan with Mobile Guard to store this vault's compact encrypted backup patch (~120B ciphertext in a low-density QR), then enter the 6-digit BACKUP code to unlock Receive.",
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
      sendApproveRequiredHint: "Enter the 6-digit APPROVE code from your phone, then click Confirm & Sign below (or press Enter).",
      sendApproveReadyHint:
        "6-digit code entered. Click Confirm & Sign or press Enter to sign — a wrong code will not burn your key.",
      sendApproveConfirmBtn: "Confirm & Sign",
      sendApproveInvalidCodeErr:
        "Invalid 6-digit APPROVE code. Check the code shown on your phone and try again — your vault key was NOT used.",
      sendApproveRetryQrBtn: "Regenerate Approval QR",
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
      companionGuideTitle: "How to use WOOV Mobile Guard on your phone",
      companionUrlLabel: "Mobile Guard page address (open ?mode=guard on phone)",
      copyCompanionUrlBtn: "Copy Address",
      companionWhyNotCamera:
        "Why not use the phone's built-in Camera app directly? WOOV QRs contain woov://guard/... custom URIs. iOS/Android Camera apps have no native app registered for woov:// — they only show plain text or fail to open it, and cannot run the single-active arbiter or compute the 6-digit HMAC code. You MUST scan inside the WOOV Mobile Guard page (Open Camera / Scan Photo / paste URI), then type the 6-digit code it shows back into this PC.",
      companionStep1:
        "1. Put this web app on your phone over HTTPS: deploy apps/wots-vault (pnpm build -> dist/) to any static HTTPS host (GitHub Pages, Cloudflare Pages, Vercel, etc. — purely client-side, zero server code receives keys), then open https://<your-host>/?mode=guard in Safari/Chrome. Add to Home Screen (PWA) for best storage retention. (On the same computer, http://localhost:1420/?mode=guard also works in a desktop browser tab.)",
      companionStep2:
        "2. Pair once: click Pair Mobile Guard above and follow the 3 steps in the PAIR dialog (export .woov to phone, scan PAIR QR inside Mobile Guard, attach the .woov file, tap Confirm).",
      companionStep3:
        "3. Daily flow: BACKUP (new vault), APPROVE (send confirmation), BURN (burn receipt) and HANDOVER all show a single static QR on this PC. Scan it inside the phone's WOOV Mobile Guard page, tap Confirm, and type the 6-digit code back on PC.",
      companionStep4:
        "4. Fallback without camera: click Copy Guard URI on any QR card, send the text to your phone (AirDrop / Messages / clipboard), and paste it into Mobile Guard's URI box at the bottom.",
      companionHttpsNote:
        "HTTPS (or localhost) is REQUIRED on the phone: browsers only expose camera (getUserMedia) and WebCrypto (crypto.subtle) in secure contexts. Plain http://192.168.x.x LAN URLs will fail to open the camera and HMAC codes. Regularly use Save .woov Shadow Backup and Export Guard State on the phone (iOS ITP may clear site data after 7 days).",
      qrTooBigTitle: "QR code exceeds single-image capacity",
      qrTooBigHint: "Use Copy Guard URI and paste it into Mobile Guard's manual URI input box.",
      qrPanelErrorTitle: "Guard panel error",
      chainSafetyChecking: "Verifying restored vault keys against on-chain spend history...",
      chainSafetyWipedWarn: (count) =>
        `Anti-double-sign protection: ${count} restored vault key(s) were already spent on-chain and have been cryptographically erased with burn records.`,
      chainSafetyQuarantinedWarn: (count) =>
        `${count} restored vault key(s) remain quarantined from signing because chain status could not be verified online. Connect to CKB RPC and sync chain status before using them.`,
      chainSafetyCheckedOk: "Online chain check passed on this network. Restored vaults still require your explicit confirmation button below before signing.",
      chainUnverifiedWarn:
        "This vault's key was restored from a backup and is quarantined until an online chain-spend check confirms it has not been spent on this exact network script. Connect to CKB RPC and sync chain status (or click Refresh).",
      companionUrlUnconfiguredHint: "No phone-reachable HTTPS Guard page URL configured yet. Paste your deployed https://.../?mode=guard address into the field above to enable copying it for your phone (or open it via localhost on this machine).",
      lanConnectTitle: "Open Guard on Phone via LAN (Built-in Server)",
      lanQrLabel: "LAN Mobile Guard page URL QR",
      lanEntryQrBadge: "Scan with phone Camera",
      lanStep1:
        "1. Open automatically: this PC already runs a local LAN HTTPS server serving the Guard web page directly. Scan this entry QR with your phone's built-in Camera app and open the link (phone must be on the same Wi-Fi/LAN). No GitHub Pages / Vercel deployment needed.",
      lanStep2:
        "2. First-open certificate prompt (expected): to enable camera scanning, WebCrypto and Web Locks, browsers require HTTPS — plain http://192.168.x.x disables them. The certificate is self-signed locally by your PC and never sent anywhere. Tap 'Advanced → Continue' (iPhone Safari: 'Show Details → Visit This Website').",
      lanStep3:
        "3. Then scan inside the Guard page: use the Guard page's own Open Camera / Scan Photo to scan the PAIR / BACKUP / APPROVE / BURN codes on this PC. During PAIR, tap 'Fetch Base .woov from PC' on the phone to pull the encrypted base file over LAN — no AirDrop needed. Keep 'Save .woov Shadow Backup' habits in case LAN IP/port changes.",
      lanUrlLabel: "LAN Guard URL (phone and PC must be on the same Wi-Fi / LAN; edit or pick another interface if needed)",
      lanManualUrlHint: "LAN IP not auto-detected — type your PC's LAN IP above to generate the QR (phone and PC must share a network).",
      lanRefreshBtn: "Refresh IP",
      lanCompactHint:
        "Phone hasn't opened the Guard web page yet? Scan this entry code with the phone's Camera app to open it over LAN, then scan the Guard QR above inside that page.",
      lanModalToggle: "Phone hasn't opened Guard page? Show LAN entry QR",
      externalHostingToggle: "Advanced: Use an external HTTPS hosted URL (cross-network / remote access)",
      restoredChainConfirmBtn: "Confirm Chain Status & Unlock This Vault (This Network Only)",
      restoredChainConfirmHint:
        "Online check found no spend for this vault on the current network script, but chain queries cannot prove it was never signed in an unbroadcast transaction elsewhere. Only click to confirm after checking on-chain history and your records — unlock applies ONLY to this vault and this network script.",
      restoredChainConfirmedOk: "Confirmed chain status for this vault on current network — local signing unlocked for it.",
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
        "Base .woov omitted from QR due to size. Fetch it from the PC over LAN below, or attach an exported .woov file manually (both digest-verified locally).",
      fetchBaseFromPcBtn: "Fetch from PC (LAN)",
      fetchBaseFromPcFailed:
        "Could not fetch base .woov from this page's server. Confirm the phone opened the page via the PC's LAN entry QR and the PC pairing dialog is still open — or attach the .woov file manually.",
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
        `Incoming PC revision (v${inc}) exceeds the safe handover alignment window above phone revision (v${ph}, max jump +10,000). Export the latest .woov from this phone and re-import on PC, or re-pair/resync before handover.`,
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
      storageQuotaFullErr:
        "Phone browser localStorage is FULL (5 MiB quota) — this change was NOT saved. Do NOT enter codes from unsaved screens. Immediately export Guard State JSON and save the .woov shadow backup below, then free space or import into a fresh browser/PWA profile.",
      storageSaveErr: (d) =>
        `Failed to persist Mobile Guard state to browser storage (change NOT saved, no code issued): ${d}. Export Guard State JSON now to protect your data.`,
      storageQuotaWarn: (used, quota) =>
        `Phone storage is approaching its limit (~${used} MiB used of ${quota} MiB localStorage quota). Regularly Save .woov Shadow Backup and Export Guard State to Files / iCloud so you never lose backups or approvals.`,
      storageUsageLabel: (used) => `Storage ~${used} / 5.00 MiB`,
      storageSelfRescueHint: "Unsaved changes are not shown as codes. Export Guard State JSON below for self-rescue:",
      insecureContextWarn:
        "Insecure context detected (not HTTPS or localhost): browser camera (getUserMedia) and WebCrypto (crypto.subtle) are disabled by the browser. Open this page via an https:// URL (or http://localhost on the same machine) to scan and compute 6-digit codes.",
      howToUseTitle: "How to use (why not the phone's built-in Camera app?)",
      howToUseStep1:
        "Cannot scan with iPhone/Android Camera directly: WOOV QR codes are woov://guard/... URIs. Your system camera has no app to handle woov:// — it only displays text. Scanning here runs the single-active WOTS arbiter and computes your 6-digit code.",
      howToUseStep2:
        "Open via the PC's LAN entry QR (local HTTPS served by your PC) so camera, WebCrypto and Web Locks are all enabled; or use your own HTTPS host. Plain http://192.168.x.x URLs disable those browser APIs. Add to Home Screen for convenience.",
      howToUseStep3:
        "Tap 'Open Camera' below (or 'Scan Photo' / paste URI if QR couldn't be scanned on PC) to scan the desktop's QR, review the vault/amount/revision, then tap Confirm.",
      howToUseStep4:
        "A 6-digit code appears — type it into the matching dialog on your computer to finish. Keep browser tabs on the same site URL; regularly Save .woov Shadow Backup and Export Guard State.",
      handoverRevAlignNote: (inc, next) =>
        `Revision alignment: new PC is at v${inc} (ahead of phone). Confirming this handover automatically aligns phone to v${next}. Previous binding is kept so you can undo if needed.`,
      undoHandoverBtn: "Undo Last Handover (Restore Previous PC)",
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
      companionUrlHint: "打开此说明查看并复制手机端 Guard 网页地址（手机端需 HTTPS 访问）",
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
        "轻量配对二维码（v2 紧凑格式）。三步完成配对：(1) 手机打开 Guard 网页（未打开可展开下方局域网入口码用相机扫开）；(2) 在 Guard 网页内扫此配对码，点「从电脑获取基础 .woov」局域网自动拉取（或附加 AirDrop/文件传来的 .woov）；(3) 点击手机确认按钮后，把显示的 6 位 PAIR 码输入电脑。",
      modalBackupTitle: (i) => `强制影子备份 · 保险库 #${i}`,
      modalBackupSub:
        "用手机 Mobile Guard 网页扫描此二维码保存紧凑加密的增量备份（约 120B 密文、低密度大格子二维码），输入手机显示的 6 位 BACKUP 确认码后解锁收款。",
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
      sendApproveRequiredHint: "输入手机端 6 位 APPROVE 确认码后，点击下方「确认并签发」按钮或直接按回车。",
      sendApproveReadyHint: "已输入 6 位确认码：点击「确认并签发」或按回车完成签名（若确认码错误不会消耗私钥）。",
      sendApproveConfirmBtn: "确认并签发",
      sendApproveInvalidCodeErr:
        "6 位 APPROVE 确认码不正确，请核对手机端显示的验证码后重试（保险库私钥未被消耗，可继续签名）。",
      sendApproveRetryQrBtn: "重新生成审批二维码",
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
      companionGuideTitle: "手机端怎么用？（为什么不能用自带相机直接扫）",
      companionUrlLabel: "手机 Guard 网页地址（在手机浏览器打开 ?mode=guard）",
      copyCompanionUrlBtn: "复制地址",
      companionWhyNotCamera:
        "为什么不能直接用手机自带「相机」App 扫？WOOV 二维码内容是 woov://guard/... 自定义协议。iOS/安卓系统相机没有注册处理 woov:// 的原生 App，扫出来只是一段文字或提示无法打开，既不会执行单活防双签裁判逻辑，也不会算出 6 位确认码。必须在手机的 WOOV Mobile Guard 网页内扫码（打开摄像头 / 相册识别 / 粘贴 URI），再把网页显示的 6 位码敲回电脑。",
      companionStep1:
        "1. 让手机通过 HTTPS 打开这个网页：把前端静态产物部署到任意 HTTPS 静态托管（如 GitHub Pages / Cloudflare Pages / Vercel；本应用纯前端本地运行，不把任何密钥发给服务器），然后在手机浏览器打开 https://<你的域名>/?mode=guard，建议「添加到主屏幕」作为 PWA 使用。（在同一台电脑上测试也可用 http://localhost:1420/?mode=guard。）",
      companionStep2:
        "2. 首次配对：点击上方「配对 Mobile Guard」，按弹窗里的三步指引操作（导出 .woov 发到手机 → 手机网页内扫 PAIR 码并附加该 .woov 文件 → 手机确认后把 6 位码输入电脑）。",
      companionStep3:
        "3. 日常使用：新建备份（BACKUP）、转账签发（APPROVE）、烧毁回执（BURN）、换机交接（HANDOVER）都会在电脑弹出单张低密度二维码。在手机 Guard 网页内扫码、点确认，再把 6 位码敲回电脑即可。",
      companionStep4:
        "4. 没摄像头也能兜底：点击二维码卡片上的「复制 Guard URI」，通过 AirDrop / 微信文件助手 / 剪贴板把文本发到手机，粘贴到手机 Guard 页面底部的 URI 输入框。",
      companionHttpsNote:
        "手机端必须 HTTPS（或 localhost）：浏览器只在安全上下文开放摄像头（getUserMedia）和 WebCrypto（crypto.subtle）。用普通 http://192.168.x.x 局域网地址打开会导致打不开摄像头、算不出 6 位码。请定期在手机上点击「保存 .woov 影子备份」和「导出裁判状态」留存到文件/iCloud（iOS ITP 可能 7 天清理网页存储）。",
      qrTooBigTitle: "二维码内容超出单码容量上限",
      qrTooBigHint: "请点击「复制 Guard URI」，将文本粘贴到手机 Mobile Guard 底部手动 URI 输入框处理。",
      qrPanelErrorTitle: "手机裁判面板出现异常",
      chainSafetyChecking: "正在联网核对恢复出的私钥是否已在链上花费...",
      chainSafetyWipedWarn: (count) =>
        `防双签保护已触发：${count} 个恢复出的保险库私钥在链上早已被花费，已执行私钥擦除并写入烧毁记录。`,
      chainSafetyQuarantinedWarn: (count) =>
        `有 ${count} 个恢复出的保险库私钥仍处于隔离保护状态（无法联网核实链上花费状态，已禁止本地签名）。请连接 CKB RPC 节点并同步链上状态后再使用。`,
      chainSafetyCheckedOk: "已通过当前网络在线链上核对。恢复出的保险库仍需点击对应确认按钮后才能签发。",
      chainUnverifiedWarn:
        "该保险库私钥刚从备份恢复，尚未在当前网络脚本上完成链上已花费核对（隔离保护中，禁止签名以防 WOTS 双签）。请联网并点击「刷新」完成链上同步。",
      companionUrlUnconfiguredHint: "尚未配置手机可访问的 HTTPS Guard 页面地址。请在上方输入框粘贴您已部署的 https://.../?mode=guard 地址后即可复制给手机（本机测试也可用 localhost）。",
      lanConnectTitle: "局域网直连：手机扫码即开 Guard 网页（内置服务）",
      lanQrLabel: "局域网 Mobile Guard 网页入口二维码",
      lanEntryQrBadge: "手机自带相机扫此码",
      lanStep1:
        "1. 无需自己部署：电脑启动时已内置局域网 HTTPS 服务，直接把 Guard 网页提供给手机。用手机自带「相机」扫此入口码并点击打开链接即可（手机需与电脑连同一 Wi-Fi / 局域网），无需再传文件或部署到 GitHub Pages / Vercel。",
      lanStep2:
        "2. 首次打开提示证书风险属正常：浏览器规定非 HTTPS 会禁用摄像头、WebCrypto 和 Web Locks（普通 http://192.168.x.x 全被禁），所以本机服务使用电脑本地自签名的 HTTPS 证书，数据不出局域网。点「高级 → 继续前往」（iPhone Safari：「显示详细信息 → 访问此网站」）即可打开。",
      lanStep3:
        "3. 进网页后再扫业务码：在手机 Guard 网页里点「打开摄像头扫码」（或拍照识别）扫电脑上的配对/备份/签发/烧毁码。首次配对时点手机上的「从电脑获取基础 .woov」即可局域网直接拉取加密基座文件，无需 AirDrop 传文件。若以后局域网 IP 或端口变化导致网页存储不共享，可重新配对或用已导出的 .woov 影子备份恢复。",
      lanUrlLabel: "局域网 Guard 地址（手机与电脑须在同一 Wi-Fi / 局域网；多网卡或特殊网络可手动改地址或点下方候选 IP）",
      lanManualUrlHint: "未自动探测到局域网 IP —— 可在下方输入框手动填写电脑的局域网 IP 生成入口二维码（手机与电脑须在同一网络）。",
      lanRefreshBtn: "刷新 IP",
      lanCompactHint:
        "手机还没打开 Guard 网页？先用手机自带「相机」扫这个入口码通过局域网打开网页，再在该网页内扫上方的配对/业务二维码。",
      lanModalToggle: "手机还没打开 Guard 网页？点这里显示局域网入口码",
      externalHostingToggle: "高级选项：使用外部 HTTPS 托管地址（跨网络 / 异地访问）",
      restoredChainConfirmBtn: "确认链上状态并解锁本保险库（仅限当前网络）",
      restoredChainConfirmHint:
        "在线核对在当前网络脚本上未发现该库被花费，但链上查询无法证明它未在其他电脑签署过未广播交易。请先核对链上历史与你的记录再点击确认——解锁仅对这一个保险库和当前网络脚本生效并落盘持久化。",
      restoredChainConfirmedOk: "已确认本保险库在当前网络的链上状态，本地签名已解锁（仅限当前网络）。",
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
        "二维码未内嵌基础密文。可点击下方「从电脑获取」（局域网自动拉取并校验摘要），或手动选择已导出的 .woov 文件附加。",
      fetchBaseFromPcBtn: "从电脑获取基础 .woov",
      fetchBaseFromPcFailed:
        "未能从当前网页所在服务器获取基础 .woov。请确认手机是通过电脑上的局域网入口二维码打开本页，且电脑端配对窗口仍在进行（也可手动选择 .woov 文件附加）。",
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
        `新电脑版本 (v${inc}) 超出手机端版本 (v${ph}) 的安全对齐窗口（最大允许领先 +10,000）。请先从手机导出最新 .woov 到新电脑导入，或先重新同步后再交接，拒绝异常版本号投毒。`,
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
      storageQuotaFullErr:
        "手机浏览器本地存储已满（localStorage 5 MiB 上限）——本次变更未保存！请勿使用未落盘页面显示的确认码。请立即点击下方按钮导出裁判状态 JSON 并保存 .woov 影子备份，然后清理浏览器空间或在新的浏览器/主屏幕 PWA 环境中导入恢复。",
      storageSaveErr: (d) =>
        `写入手机浏览器存储失败（变更未保存、不发放确认码）：${d}。请立即导出裁判状态 JSON 备份数据。`,
      storageQuotaWarn: (used, quota) =>
        `手机存储空间接近上限（已用约 ${used} MiB / 配额 ${quota} MiB）。请定期「保存 .woov 影子备份」并「导出裁判状态」到「文件 / iCloud」，防止数据丢失或写入失败。`,
      storageUsageLabel: (used) => `存储占用 约 ${used} / 5.00 MiB`,
      storageSelfRescueHint: "未落盘的变更不会显示确认码。可先通过下方按钮自救导出当前状态：",
      insecureContextWarn:
        "当前页面不是安全上下文（非 HTTPS 也非 localhost）：浏览器禁止访问摄像头（getUserMedia）和加密计算接口（crypto.subtle）。请改用 https:// 地址（或本机 http://localhost）打开此页面后再扫码和生成确认码。",
      howToUseTitle: "手机端使用说明（为什么不能直接用系统相机扫？）",
      howToUseStep1:
        "不能直接用 iPhone/安卓自带相机 App 扫：WOOV 二维码是 woov://guard/... 自定义链接，系统相机没有对应 App 处理它，只会显示一串文本。在本网页内扫码才会执行单活裁判、影子备份逻辑并算出 6 位确认码。",
      howToUseStep2:
        "请用手机自带相机扫电脑上的「局域网入口二维码」打开本页（电脑本机直传的 HTTPS，摄像头、WebCrypto、Web Locks 均可用），也可使用您自己的 HTTPS 托管地址；避免用普通 http://192.168.x.x 打开（浏览器会禁用上述接口）。可「添加到主屏幕」方便下次打开。",
      howToUseStep3:
        "点击下方「打开摄像头扫码」（或拍照识别 / 手动粘贴 URI）扫描电脑屏幕上的二维码，核对金额、地址或版本号后点击确认按钮。",
      howToUseStep4:
        "手机显示 6 位确认码后，把这 6 位数字输入电脑对应弹窗完成确认。建议定期点击上方「保存 .woov 影子备份」和「导出裁判状态」留存文件。",
      handoverRevAlignNote: (inc, next) =>
        `版本号自动对齐：新电脑当前版本 v${inc} 领先于手机，确认交接后手机版本将自动对齐至 v${next}（已保留原绑定快照，如需撤回可点击恢复）。`,
      undoHandoverBtn: "撤回上次交接（恢复原主力电脑）",
    },
  },
};
