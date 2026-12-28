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
    backupPassphraseLabel: string;
    localPassphraseLabel: string;
    missingLocalPassErr: string;
    importLocalMergeHint: string;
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
    unlockPassphraseLabel: string;
    strengthLabel: string;
    strengthWeak: string;
    strengthFair: string;
    strengthStrong: string;
    strengthPq: string;
    passphraseLengthCount: (n: number) => string;
    passphraseMismatch: string;
    missingBackupErr: string;
    creatingBusy: string;
    unlockingBusy: string;
    importingBusy: string;
    createdOk: string;
    unlockedOk: string;
    importRestoredOk: (count: number, quarantined: number) => string;
    importMergedOk: (
      added: number,
      alreadyPresent: number,
      preservedLocalOnly: number,
      burnApplied: number,
      quarantined: number,
      snapshotSaved: boolean,
    ) => string;
    importMergedPairHint: string;
    lockedOk: string;
  };
  badge: {
    funded: string;
    unused: string;
    pending: string;
    burned: string;
    keyErased: string;
    pendingBackup: string;
    backupRequired: string;
    guardBackedUp: string;
    localBackupVerified: string;
    diskOnlyUnbacked: string;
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
    v1LegacyNote: string;
    v1CreateDisabledHint: string;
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
    vaultRelayBtn: string;
    vaultRelayCreated: (i: number) => string;
    feeModeLabel: string;
    selfPaidTitle: string;
    selfPaidSub: string;
    allFeeTierLabel: string;
    allFeeLow: string;
    allFeeNormal: string;
    allFeeHigh: string;
    allFeeCustom: string;
    allFeeCustomPlaceholder: string;
    allFeeQuoteSummary: (rate: string, feeCkb: string, feeSh: string, bytes: number) => string;
    nonPqDestWarning: string;
    lateDepositAlert: (amountCkb: string) => string;
    sweepAllBurnCta: string;
    partialTitle: string;
    partialSub: string;
    partialRecommendedBadge: string;
    partialFeeMissingNotice: string;
    goToSettings: string;
    initFeeLabel: string;
    feeRateHint: string;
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
    receiptFeeSponsor: (shannons: string, feeRate: string) => string;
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
    targetRateEstimate: (rate: string, sizeBytes: number) => string;
    policyHint: string;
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
    partialFeeChangedErr: (prevFee: string, newFee: string) => string;
    invalidFeeInputErr: string;
    partialKeyMissingErr: string;
    signingAndBurning: (index: number) => string;
    broadcastingPartial: string;
    waitingCommit: string;
    broadcastPreviewPartialOk: (bytes: number) => string;
    broadcastPreviewCommittedOk: (hash: string) => string;
    broadcastOk: (status: string, hash: string, cycles: string) => string;
    postSignBroadcastError: (err: string) => string;
    broadcastPartialOk: (status: string, hash: string, feeShannons: string, feeRate: string, cycles: string) => string;
    newFeeTooLowErr: (nextFee: string, currFee: string) => string;
    missingPartialPayloadErr: string;
    previewBumpOk: (status: string, bytes: number, fee: string) => string;
    bumpingFeeBusy: (fee: string) => string;
    bumpSuccessOk: (status: string, hash: string, cycles: string, feeShannons: string, feeRate: string) => string;
    bumpNoPoolConflictOk: (feeShannons: string, feeRate: string) => string;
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
    repairPassTitle: string;
    repairPassSub: string;
    repairPassLabel: string;
    repairPassConfirmBtn: string;
    routeABoundaryNote: string;
    backupWizardTitle: (i: number) => string;
    backupWizardSub: string;
    wizardPairGuardTitle: string;
    wizardPairGuardSub: string;
    wizardLocalBackupTitle: string;
    wizardLocalBackupSub: string;
    wizardLocalExportBtn: string;
    wizardLocalVerifyBtn: string;
    wizardLocalFileLabel: string;
    wizardLocalPassLabel: string;
    wizardDiskOnlyTitle: string;
    wizardDiskOnlySub: string;
    wizardDiskOnlyPlaceholder: string;
    wizardDiskOnlyConfirmBtn: string;
    localBackupVerifiedOk: string;
    diskOnlyUnlockedOk: (i: number) => string;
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
    retryWithNewSponsorBtn: string;
    exportTxHexBtn: string;
    exportTxHexOk: (filename: string) => string;
    missingFrozenTxHexErr: string;
    retryBroadcastErrorKept: (err: string) => string;
    modalPairTitle: string;
    modalPairSubInline: string;
    modalPairSubExternal: string;
    modalPairLanHint: string;
    repairHint: string;
    preparingGuardQr: string;
    verifyingCodeBusy: string;
    invalidPairCodeErr: string;
    invalidBackupCodeErr: string;
    invalidBurnCodeErr: string;
    invalidHandoverCodeErr: string;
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
    lockIntentHint: string;
    lockIntentHoldIdle: string;
    lockIntentHoldHolding: string;
    heroLockedIntentTitle: string;
    heroLockedIntentSub: (destShort: string, modeLabel: string, digestShort: string) => string;
    resumeLockedSweepBtn: string;
    intentLockedStripTitle: string;
    intentLockedStripSub: string;
    closeAndResumeLaterBtn: string;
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
    lanManualToggle: string;
    lanOpenEntryBtn: string;
    lanHideEntryBtn: string;
    step1Scan: string;
    step2Confirm: string;
    step3Code: string;
    advancedSettingsToggle: string;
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
    pairRepairTitle: string;
    pairRebindNote: string;
    pairIdempotentNote: string;
    handoverIdempotentNote: string;
    pairStateChangedRetryErr: string;
    handoverStateChangedRetryErr: string;
    pairInlineOk: string;
    pairNeedBase: string;
    fetchBaseFromPcBtn: string;
    fetchBaseFromPcFailed: string;
    fetchBaseNoSessionErr: string;
    fetchBaseTimeoutErr: string;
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
    blockInactiveUnpairedHint: string;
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
    burnIdempotentNote: string;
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
    manageToolsTitle: string;
    unpairedHint: string;
    vaultLabel: string;
    backupAuthOk: string;
    codeReadyHint: string;
    scanNextBtn: string;
    showTechDetails: string;
    handoverRevAlignNote: (incomingRev: number, nextRev: number) => string;
    undoHandoverBtn: string;
    resetGuardConfirmTitle: string;
    resetGuardConfirmDesc: string;
    resetGuardConfirmBtn: string;
    importGuardConfirmTitle: string;
    importGuardConfirmDesc: string;
    importGuardConfirmBtn: string;
    importGuardInvalidErr: (detail: string) => string;
    cancelBtn: string;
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
      securityBadge: "Argon2id + AES-256-GCM · Rust-Only Keys · Local Key Removal & Zeroize",
      tabCreate: "New Keystore",
      tabUnlock: "Unlock",
      tabImport: "Import .woov",
      createTitle: "Protect Your One-Off Vaults",
      createSub:
        "TESTNET / DEVNET PREVIEW ONLY — do not store real long-term assets. Set a passphrase to encrypt vault keys locally (~/.woov/keystore.enc, 0600). Keys never enter the WebView; on signing, sk_seed is removed from this active keystore and zeroized in RAM (old .woov backups or snapshots may still hold ciphertext — never reuse spent addresses).",
      unlockTitle: "Unlock WOOV Keystore",
      unlockSub:
        "Enter your passphrase to decrypt active WOTS signing keys into Rust memory (`RLIMIT_CORE=0`, `zeroize`).",
      importTitle: "Import / Restore .woov Backup",
      importSub:
        "Select an encrypted `.woov` file and enter its backup passphrase. If no local keystore exists, it is restored directly; if one exists, entries are safely merged by lock_args instead of overwriting it.",
      backupPassphraseLabel: "Backup Passphrase (.woov file)",
      localPassphraseLabel: "Current Local Keystore Passphrase (required for merge)",
      missingLocalPassErr: "Enter your current local keystore passphrase to safely merge with this device's existing vaults.",
      importLocalMergeHint:
        "A local keystore already exists on this device. Merge preserves local-only unburned keys and existing burn records. Enter your current local passphrase to unlock it for merging; the merged keystore keeps this local passphrase.",
      passphraseLabel: "Keystore Passphrase (min 12 chars)",
      passphrasePlaceholder: "Enter strong passphrase (12+ chars)...",
      confirmLabel: "Confirm Passphrase",
      confirmPlaceholder: "Re-enter passphrase...",
      createBtn: "Create Encrypted Keystore",
      unlockBtn: "Unlock WOOV",
      backupFileLabel: "Encrypted .woov Backup",
      chooseFileBtn: "Choose .woov File",
      backupPastePlaceholder: 'Paste encrypted `.woov` JSON backup (`"format": "woov-keystore"`)...',
      importBtn: "Verify & Import Backup",
      passphraseTooShort: "Passphrase must be at least 12 characters",
      unlockPassphraseLabel: "Keystore Passphrase",
      strengthLabel: "Strength",
      strengthWeak: "Weak",
      strengthFair: "Fair",
      strengthStrong: "Strong",
      strengthPq: "Post-Quantum Grade",
      passphraseLengthCount: (n) => `${n} / 12+ chars`,
      passphraseMismatch: "Passphrases do not match",
      missingBackupErr: "Select or paste an encrypted .woov backup first",
      creatingBusy: "Deriving Argon2id key & creating encrypted keystore...",
      unlockingBusy: "Deriving Argon2id key & decrypting keystore...",
      importingBusy: "Verifying backup & importing safely...",
      createdOk: "Created encrypted WOOV keystore",
      unlockedOk: "WOOV keystore unlocked",
      importRestoredOk: (count, quarantined) =>
        `Restored ${count} vault(s) from encrypted backup into a new local keystore (local passphrase = backup passphrase). ${quarantined} restored key(s) are quarantined until online chain verification. Restoration does not mean they are backed up to Mobile Guard.`,
      importMergedOk: (added, alreadyPresent, preservedLocalOnly, burnApplied, quarantined, snapshotSaved) =>
        `Merged backup by lock_args: added ${added} new vault(s), ${alreadyPresent} already-present vault(s) kept unchanged, applied ${burnApplied} backup burn record(s) to local unburned keys (${quarantined} key(s) currently quarantined pending chain check), preserved ${preservedLocalOnly} local-only unburned vault(s). Local passphrase unchanged; merging is not a Mobile Guard backup.${snapshotSaved ? " Pre-merge encrypted snapshot saved in backups/ next to keystore.enc." : " No keystore rewrite — existing keystore file left untouched."}`,
      importMergedPairHint:
        "Newly merged vaults are NOT backed up to your phone yet. To archive them verifiably to your paired phone, complete Handover first if required, then use Settings -> Re-Pair Phone (PAIR QR archives the full updated keystore) — single-vault BACKUP QR may conflict with older phone patches.",
      lockedOk: "WOOV keystore locked & memory zeroized",
    },
    badge: {
      funded: "Ready",
      unused: "Unused",
      pending: "Pending",
      burned: "Burned",
      keyErased: "Key Erased",
      pendingBackup: "Pending Backup",
      backupRequired: "Backup Required",
      guardBackedUp: "Guard Backed Up",
      localBackupVerified: "Local .woov Verified",
      diskOnlyUnbacked: "Disk-Only (Unbacked)",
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
      burnedPendingSub: "Local active key removed/zeroized · Transaction NOT confirmed on chain yet; frozen recovery materials retained",
      burnedConfirmedSub: "Transaction confirmed on chain (>= 6 blocks) · Safe for optional Guard receipt archive",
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
      networkSub: "Switch between CKB Pudge Testnet and local offckb Devnet · Technical preview only, do NOT store real long-term assets",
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
        `Argon2id + AES-256-GCM (0600) · ${active} active key${active === 1 ? "" : "s"}, ${burned} removed from local active store`,
      keystoreCipher: "AES-256-GCM + zeroize",
      exportBackupBtn: "Export .woov Backup",
      importBackupBtn: "Import .woov",
      lockNowBtn: "Lock WOOV",
      changePassTitle: "Change Keystore Passphrase",
      changePassSub: "Re-encrypts ~/.woov/keystore.enc with a new Argon2id salt & AES-GCM nonce",
      currPassPlaceholder: "Current passphrase",
      newPassPlaceholder: "New passphrase (min 12 chars)",
      confirmPassPlaceholder: "Confirm new passphrase",
      changePassBtn: "Update Passphrase",
      importModalTitle: "Import Encrypted .woov Backup",
      importModalSub:
        "Safe merge by lock_args (never overwrites local vaults): local-only unburned keys are kept, local burn records are never resurrected, and a verified pre-merge encrypted snapshot is saved before writing. Newly imported keys are quarantined for chain verification and are not backed up to Mobile Guard by this action. Local passphrase unchanged.",
      v1LegacyNote: "Legacy v1 (RFC 8391) — inspection & recovery only; new fund vaults use v2 WOTS+C.",
      v1CreateDisabledHint: "New vault creation is disabled for legacy v1; switch to v2 WOTS+C (292 B).",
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
      fullSweepBadge: "Sweep All & Burn Key (No Change)",
      destLabel: "Recipient Address",
      vaultRelayBtn: "Relay to My PQ Vault",
      vaultRelayCreated: (i) => `Created & selected new PQ Vault #${i} as relay destination`,
      feeModeLabel: "Fee & Sighash Mode",
      selfPaidTitle: "Vault Self-Paid (All)",
      selfPaidSub: "RFC PR #446 Proposal 0x00 · Dynamic node fee tiers; key wiped after precheck (no re-sign if stuck)",
      allFeeTierLabel: "All-Mode Miner Fee Rate",
      allFeeLow: "Low",
      allFeeNormal: "Normal",
      allFeeHigh: "High",
      allFeeCustom: "Custom sh/KB",
      allFeeCustomPlaceholder: "e.g. 2000",
      allFeeQuoteSummary: (rate, feeCkb, feeSh, bytes) =>
        `${rate} sh/KB · ${feeCkb} CKB (${feeSh} sh) · ${bytes} B`,
      nonPqDestWarning:
        "Non-PQ destination: sending to a classical secp256k1 address terminates post-quantum protection. External All-mode sweeps also cannot be RBF/self-CPFP rescued if stuck.",
      lateDepositAlert: (amountCkb) =>
        `CRITICAL: Burned one-time WOTS address received ${amountCkb} CKB! Do NOT sign again — signing twice leaks private hash chains. Keep Send disabled.`,
      sweepAllBurnCta: "Sweep All & Burn Key (No Change)",
      partialTitle: "External Fee Payer (RBF)",
      partialSub: "Partial 0x01 · Fee decoupled from D1 digest — bump fee or resume anytime with the same 6-digit code",
      partialRecommendedBadge: "Recommended",
      partialFeeMissingNotice:
        "Partial Sighash needs your own Secp256k1 fee-payer key to cover miner fees. Add one in Settings (kept in memory only).",
      goToSettings: "Open Settings",
      initFeeLabel: "Initial Fee Rate (shannons/KB, min 1,000)",
      feeRateHint:
        "Fee is computed from actual serialized transaction bytes × fee rate (never below 1,000 sh/KB or node min_fee_rate). Absolute fee is shown on the next review screen.",
      feeLowLabel: "Min 1,000",
      feeStdLabel: "Standard 2,000",
      feeFastLabel: "Fast 5,000",
      nextBtn: "Review Transaction",
      backBtn: "Back & Edit",
      holdToSignIdle: "Hold 1.2s to Sign Once",
      holdToSignHolding: "Keep holding to sign...",
      receiptAmount: "Amount Sent",
      receiptRecipient: "Recipient",
      receiptFee: "Miner Fee",
      receiptFeeSponsor: (s, rate) => `External Fee Payer · ${s} shannons @ ${rate} sh/KB`,
      receiptFeeVault: (ckb) => `${ckb} CKB (from Vault)`,
      receiptScheme: "Signature Scheme",
      receiptDigest: "Message Digest",
      burnWarning: (i) =>
        `Testnet/Devnet preview only. Signing removes Vault #${i}'s key from this device's active keystore immediately (before chain confirmation); an All-mode tx stuck in mempool cannot be re-signed for higher fee. Never reuse this address after spending.`,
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
      targetRateEstimate: (rate, size) => `Estimated target fee rate: ~${rate} sh/KB (for ~${size} B tx)`,
      policyHint:
        "Keyless RBF works only within node mempool policy: RBF must be enabled (min_rbf_rate > min_fee_rate), new fee must cover replaced fees plus min_rbf_rate×size, and new unconfirmed inputs or excessive replacement chains are rejected. WOTS signature itself stays valid.",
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
      minInitFeeErr: "Initial fee rate must be an integer of at least 1,000 shannons/KB",
      partialFeeChangedErr: (prev, next) =>
        `Partial fee quote changed from ${prev} to ${next} shannons before signing; transaction was NOT signed. Please review the updated fee again.`,
      invalidFeeInputErr: "Enter a valid whole-shannon fee of at least 1,000 shannons",
      partialKeyMissingErr: "Configure an external fee-payer key in Settings before using Partial Sighash.",
      signingAndBurning: (i) => `Signing and removing local active key for Vault #${i}...`,
      broadcastingPartial: "Broadcasting Partial Sighash transaction with external fee payer...",
      waitingCommit: "Estimating cycles and waiting for confirmation...",
      broadcastPreviewPartialOk: (bytes) =>
        `Signed and froze ${bytes} B signature; tx confirming (keyless RBF allowed within node policy)`,
      broadcastPreviewCommittedOk: (hash) => `Transaction signed and confirmed: ${hash}`,
      broadcastOk: (st, hash, cycles) =>
        st === "confirmed_on_chain"
          ? `Transaction confirmed on chain (>= 6 blocks): ${hash} (${cycles} cycles)`
          : `Submitted to RPC / not confirmed for burn cleanup (status: ${st}): ${hash} (${cycles} cycles)`,
      postSignBroadcastError: (err) =>
        `Local active key was removed after signing, but broadcast/RPC step failed. Frozen transaction and witness are preserved on disk — use Retry (zero re-signing) or Export Signed HEX. Error: ${err}`,
      broadcastPartialOk: (st, hash, fee, rate, cycles) =>
        `Broadcast (${st}): ${hash} · fee ${fee} shannons (${rate} sh/KB) · ${cycles} cycles`,
      newFeeTooLowErr: (nextFee, currFee) =>
        `New fee (${nextFee} shannons) must exceed current (${currFee} shannons)`,
      missingPartialPayloadErr: "Missing frozen Partial Sighash payload; cannot speed up.",
      previewBumpOk: (st, bytes, fee) =>
        `Fee bump succeeded (${st})! Reused the same ${bytes} B frozen signature with ${fee} shannons.`,
      bumpingFeeBusy: (fee) =>
        `Reusing frozen signature to bump miner fee to ${fee} shannons...`,
      bumpSuccessOk: (st, hash, cycles, fee, rate) =>
        `RBF bump succeeded (${st}): ${hash} · fee ${fee} shannons (${rate} sh/KB) · ${cycles} cycles`,
      bumpNoPoolConflictOk: (fee, rate) =>
        `Broadcast submitted (previous tx was not pending in this node's mempool; RBF replacement not guaranteed) · fee ${fee} shannons (${rate} sh/KB)`,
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
      step1SubAll: "RFC PR #446 Proposal (locks full transaction)",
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
      sectionTitle: "Mobile Guard (Phone Backup & Guard)",
      sectionSub:
        "Anti-misoperation & encrypted shadow backup tool, NOT a hardware wallet or malware-resistant 2FA. Blocks accidental 2nd-PC double-signing on honest software and keeps phone shadow backups (paired mode). If this PC is fully compromised by malware, phone approval cannot protect you (shared key on PC).",
      deviceNameLabel: "This PC Name",
      saveNameBtn: "Save Name",
      deviceIdLabel: "Machine ID",
      revisionLabel: "Guard Revision",
      pendingBackupsLabel: "Pending Backups",
      unsyncedBurnsLabel: "Unsynced Burns",
      pairBtn: "Pair Mobile Guard",
      repairBtn: "Re-Pair Phone",
      repairPassTitle: "Confirm Passphrase to Re-Pair / Resync",
      repairPassSub:
        "Route-A safeguard: replacing or resyncing your active Mobile Guard pairing requires the current keystore passphrase.",
      repairPassLabel: "Current Keystore Passphrase",
      repairPassConfirmBtn: "Verify & Show PAIR QR",
      routeABoundaryNote:
        "Route-A boundary: anti-misoperation & shadow backup only — NOT malware-resistant 2FA. Enforces 5-attempt approval session lockout and passphrase-gated re-pair.",
      backupWizardTitle: (i) => `Unlock Vault #${i} Receiving`,
      backupWizardSub:
        "Choose how to protect this one-time vault before copying its receive address or sending funds.",
      wizardPairGuardTitle: "1. Pair Mobile Guard (Recommended)",
      wizardPairGuardSub: "Keep encrypted shadow backups on your phone + anti-misoperation approval.",
      wizardLocalBackupTitle: "2. Export & Verify .woov Backup",
      wizardLocalBackupSub: "Download an encrypted .woov file, re-select it, and verify decryption with your passphrase.",
      wizardLocalExportBtn: "Download .woov",
      wizardLocalVerifyBtn: "Verify .woov & Unlock",
      wizardLocalFileLabel: "Re-select exported .woov JSON",
      wizardLocalPassLabel: "Keystore Passphrase",
      wizardDiskOnlyTitle: "3. Advanced Skip: Disk-Only Risk",
      wizardDiskOnlySub: "No backup is created. Losing this disk permanently destroys funds. Type DISK ONLY to confirm.",
      wizardDiskOnlyPlaceholder: "Type DISK ONLY",
      wizardDiskOnlyConfirmBtn: "Acknowledge Disk-Only Risk",
      localBackupVerifiedOk: "Local .woov backup verified — vault receiving unlocked.",
      diskOnlyUnlockedOk: (i) => `Vault #${i} unlocked in Disk-Only (Unbacked) mode.`,
      handoverBtn: "Handover to This PC",
      resyncBtn: "Resync Guard",
      openCompanionBtn: "Open Guard Page",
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
        "Local active key removed; transaction is NOT confirmed on chain. Retry broadcasts the exact frozen signed bytes (zero re-signing); Export HEX saves an offline copy.",
      retryWithNewSponsorBtn: "Re-pick Sponsor & Retry (Same WOTS Sig)",
      exportTxHexBtn: "Export Signed HEX",
      exportTxHexOk: (f) => `Saved frozen signed transaction HEX to ${f}`,
      missingFrozenTxHexErr:
        "No reconstructible signed transaction HEX on this device (legacy record may already have been cleaned).",
      retryBroadcastErrorKept: (err) =>
        `Rebroadcast failed — frozen transaction and recovery materials were NOT deleted and NO re-sign occurred. ${err}`,
      modalPairTitle: "Pair WOOV Mobile Guard",
      modalPairSubInline:
        "Scan this QR with WOOV Mobile Guard (includes compact encrypted base .woov snapshot), then enter the 6-digit PAIR code shown on your phone.",
      modalPairSubExternal:
        "Scan this QR inside the Guard page on your phone, confirm the base backup on phone, then enter the 6-digit code shown there.",
      modalPairLanHint:
        "Tip: keep this dialog open — after scanning PAIR inside the phone's Guard page, the phone can tap 'Fetch from PC (LAN)' to pull and checksum-verify the encrypted base .woov automatically. Export base .woov below is only needed if phone cannot reach this PC's LAN page.",
      repairHint:
        "If your phone cleared browser data, was reset, or you want to bind a replacement phone while this PC stays active, click Re-Pair Phone. Cancelling midway keeps your current pairing working.",
      preparingGuardQr: "Preparing Mobile Guard QR…",
      verifyingCodeBusy: "Verifying 6-digit code…",
      invalidPairCodeErr:
        "Incorrect 6-digit PAIR code. Confirm your phone shows the code for the latest PAIR QR currently on this PC and try again.",
      invalidBackupCodeErr:
        "Incorrect 6-digit BACKUP code. Re-check the code shown on your phone and try again.",
      invalidBurnCodeErr:
        "Incorrect 6-digit BURN code. Re-check the code shown on your phone and try again.",
      invalidHandoverCodeErr:
        "Incorrect 6-digit HANDOVER code. Re-check the code shown on your phone and try again.",
      modalBackupTitle: (i) => `Shadow Backup · Vault #${i}`,
      modalBackupSub:
        "Scan with the Guard page on your phone to save the encrypted backup, then enter the 6-digit code to unlock receiving.",
      modalBurnTitle: (i) => `Sync Burn Receipt · Vault #${i}`,
      modalBurnSub:
        "Generated only after uncached node RPC confirmed >= 6 blocks. Scan on phone to archive the receipt and remove the shadow patch, then enter the 6-digit code.",
      modalHandoverTitle: "Handover Active PC to This Machine",
      modalHandoverSub:
        "Scan with your paired phone to move active control to this PC, then enter the 6-digit code shown on phone.",
      codeInputLabel: "Enter the 6-digit code from phone",
      codeInputPlaceholder: "e.g. 123 456",
      confirmCodeBtn: "Verify 6-Digit Code",
      copyUriBtn: "Copy Link",
      skipForNowBtn: "Skip for Now",
      sendApproveTitle: "Mobile Guard Sign Approval (Mandatory)",
      sendApproveSub:
        "Scan with your paired phone for the 6-digit APPROVE code. Anti-misoperation check only (not 2FA against a malware-controlled PC): the phone shows address/amount fields sent by this PC without recomputing the digest from the tx — verify details here too.",
      sendApproveInputPlaceholder: "Enter 6-digit APPROVE code",
      sendApproveRequiredHint: "Enter the 6-digit APPROVE code from your phone, then click Confirm & Sign below (or press Enter).",
      sendApproveReadyHint:
        "6-digit code entered. Click Confirm & Sign or press Enter to sign — a wrong code will not burn your key.",
      sendApproveConfirmBtn: "Confirm & Sign",
      sendApproveInvalidCodeErr:
        "Invalid 6-digit APPROVE code. Check the code shown on your phone and try again — your vault key was NOT used.",
      sendApproveRetryQrBtn: "Regenerate Approval QR",
      lockIntentHint:
        "Review carefully before locking. No APPROVE QR has been shown to your phone yet — going back or closing leaves both devices READY.",
      lockIntentHoldIdle: "Hold 1.2s to Lock Intent & Show Guard QR",
      lockIntentHoldHolding: "Keep holding to lock intent...",
      heroLockedIntentTitle: "Sweep Intent Locked (Awaiting 6-Digit Guard Code)",
      heroLockedIntentSub: (destShort, modeLabel, digestShort) =>
        `${destShort} · ${modeLabel} · Digest ${digestShort}. Resume anytime without losing progress or drifting digest.`,
      resumeLockedSweepBtn: "Resume Locked Sweep",
      intentLockedStripTitle: "Transaction Intent Locked (Forward-Only)",
      intentLockedStripSub:
        "Inputs & D1 digest are durably frozen on this PC. Closing the app is safe — reopen anytime to resume and enter your phone's 6-digit code.",
      closeAndResumeLaterBtn: "Close (Resume Anytime)",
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
      exportBaseFirstBtn: "Export base .woov",
      companionGuideTitle: "How to use WOOV Mobile Guard on your phone",
      companionUrlLabel: "Mobile Guard page address (open ?mode=guard on phone)",
      copyCompanionUrlBtn: "Copy Address",
      companionWhyNotCamera:
        "Business QRs use woov:// links, so scan them inside the Guard page (not the system Camera app) and type the 6-digit code back on PC.",
      companionStep1:
        "Host apps/wots-vault/dist on any HTTPS static host (GitHub Pages, Vercel, etc.) and open https://<host>/?mode=guard on your phone.",
      companionStep2:
        "Pair once, then scan BACKUP / APPROVE / BURN QRs inside that phone page.",
      companionStep3:
        "If camera fails, use Copy Link and paste the text into the phone page's URI box.",
      companionStep4:
        "On the same computer you can also test with http://localhost:1420/?mode=guard.",
      companionHttpsNote:
        "Phone page must be HTTPS (or localhost). Keep regular .woov shadow backups on phone files/iCloud.",
      qrTooBigTitle: "QR code exceeds single-image capacity",
      qrTooBigHint: "Use Copy Link and paste the text into the Guard page's URI box on your phone.",
      qrPanelErrorTitle: "Guard panel error",
      chainSafetyChecking: "Verifying restored vault keys against on-chain spend history...",
      chainSafetyWipedWarn: (count) =>
        `Anti-double-sign protection: ${count} restored vault key(s) were already spent on-chain and have been removed from this local active keystore (zeroized) with burn records.`,
      chainSafetyQuarantinedWarn: (count) =>
        `${count} restored vault key(s) remain quarantined from signing because chain status could not be verified online. Connect to CKB RPC and sync chain status before using them.`,
      chainSafetyCheckedOk: "Online chain check passed on this network. Restored vaults still require your explicit confirmation button below before signing.",
      chainUnverifiedWarn:
        "This vault's key was restored from a backup and is quarantined until an online chain-spend check confirms it has not been spent on this exact network script. Connect to CKB RPC and sync chain status (or click Refresh).",
      companionUrlUnconfiguredHint: "No phone-reachable HTTPS Guard page URL configured yet. Paste your deployed https://.../?mode=guard address into the field above to enable copying it for your phone (or open it via localhost on this machine).",
      lanConnectTitle: "Phone hasn't opened Guard page? Open via LAN",
      lanQrLabel: "LAN Mobile Guard page URL QR",
      lanEntryQrBadge: "Scan with phone Camera",
      lanStep1:
        "Connect phone and PC to the same Wi-Fi, then scan the QR with your phone's Camera app.",
      lanStep2:
        "If warned about the certificate, tap 'Advanced → Continue' (iPhone: 'Show Details → Visit This Website').",
      lanStep3:
        "Once the Guard page opens, scan business QRs inside that page.",
      lanUrlLabel: "LAN Guard URL",
      lanManualUrlHint: "LAN IP not auto-detected — type your PC's LAN IP above (phone and PC must share a network).",
      lanRefreshBtn: "Refresh IP",
      lanCompactHint:
        "Scan with phone Camera to open the Guard page, then scan the business QR above inside that page.",
      lanModalToggle: "Phone hasn't opened Guard page? Show LAN entry QR",
      lanManualToggle: "Change address / pick network interface",
      lanOpenEntryBtn: "Show Entry QR",
      lanHideEntryBtn: "Hide",
      step1Scan: "Scan QR",
      step2Confirm: "Confirm on phone",
      step3Code: "Enter 6-digit code",
      advancedSettingsToggle: "Handover & disaster recovery",
      externalHostingToggle: "External HTTPS hosting (cross-network / remote)",
      restoredChainConfirmBtn: "Confirm Chain Status & Unlock This Vault (This Network Only)",
      restoredChainConfirmHint:
        "Online check found no spend for this vault on the current network script, but chain queries cannot prove it was never signed in an unbroadcast transaction elsewhere. Only click to confirm after checking on-chain history and your records — unlock applies ONLY to this vault and this network script.",
      restoredChainConfirmedOk: "Confirmed chain status for this vault on current network — local signing unlocked for it.",
    },
    mobile: {
      title: "WOOV Mobile Guard",
      subtitle: "Encrypted Backup · Double-Sign Guard",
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
        "Browser storage may be cleared by iOS — save .woov shadow backup files regularly.",
      attachBaseBtn: "Attach Base .woov",
      exportStateBtn: "Export Guard State",
      importStateBtn: "Import Guard State",
      resetGuardBtn: "Reset Guard",
      scannerTitle: "Scan Desktop QR",
      startCameraBtn: "Open Camera",
      stopCameraBtn: "Stop Camera",
      scanPhotoBtn: "Photo / Album",
      pastePlaceholder: "Or paste woov://guard/... URI directly",
      processUriBtn: "Process URI",
      cameraError: (e) => `Camera unavailable: ${e}. Use Scan Photo or paste URI below.`,
      noQrInPhoto: "No QR code detected in that image.",
      codeCardTitle: (d) => `${d} Confirmation Code`,
      codeCardHint: "Type these 6 digits into WOOV Desktop to complete this step.",
      dismissBtn: "Done",
      pairTitle: "Pair New Desktop PC",
      pairRepairTitle: "Re-Pair This Desktop PC",
      pairRebindNote:
        "This PC is already paired on your phone. Confirming updates the pairing key to match this latest QR from the same PC; existing shadow backups and approvals are kept.",
      pairIdempotentNote:
        "Already paired with this exact session — re-showing the same PAIR code (no need to fetch base .woov again).",
      handoverIdempotentNote:
        "Handover already saved on this phone — re-showing the same HANDOVER code. Enter it on the new PC to finish.",
      pairStateChangedRetryErr:
        "Pairing state on this phone just changed (possibly in another tab). Review the updated prompt and try again.",
      handoverStateChangedRetryErr:
        "Active PC or handover state on this phone changed — re-check the prompt before confirming again.",
      pairInlineOk: "Compact encrypted base .woov included inside QR.",
      pairNeedBase:
        "Base .woov file needed to finish pairing — fetch from PC or pick the exported .woov file.",
      fetchBaseFromPcBtn: "Fetch from PC (LAN)",
      fetchBaseFromPcFailed:
        "Could not fetch base .woov from this page's server. Confirm the phone opened the page via the PC's LAN entry QR and the PC pairing dialog is still open — or attach the .woov file manually.",
      fetchBaseNoSessionErr:
        "PC is reachable, but there is no active PAIR session mounted on it. On PC, reopen the Pair (or Lost Phone Recovery) QR dialog and keep it open, then tap Fetch again — or attach an exported .woov manually.",
      fetchBaseTimeoutErr:
        "Timed out fetching base .woov from PC. Check that phone and PC are on the same Wi-Fi (not 5G / VPN isolation) and the PC PAIR dialog is still open, or attach .woov manually.",
      pairBaseMatched: "Base .woov ready — checksum verified",
      pairBaseMismatch:
        "The fetched/attached .woov does NOT match this PAIR QR's checksum. It may come from an older pairing dialog — reopen Pair on PC, re-scan the newest PAIR QR, then fetch or attach again.",
      pairConfirmBtn: "Bind PC & Show PAIR Code",
      backupTitle: (i) => `Encrypted Shadow Backup · Vault #${i}`,
      backupIdempotentNote: "Already backed up — showing the matching code again.",
      backupConfirmBtn: "Save Encrypted Patch & Show Code",
      approveTitle: (i) => `Approve One-Time Sign · Vault #${i}`,
      approveIdempotentNote: "Identical transaction already approved — showing same code.",
      approveConfirmBtn: "Approve One-Time Sign",
      approveWarn:
        "Approving binds this vault to one digest on honest clients. Boundary: address/amount shown above come from the PC QR and are NOT re-hashed against the digest; Mobile Guard prevents user mistakes, NOT malware that fully controls the PC.",
      blockInactiveTitle: "INACTIVE DEVICE BLOCKED",
      blockInactiveDesc: (inc, act) =>
        `Request came from ${inc}, but this Mobile Guard is locked to active PC ${act}. No approval code can be issued.`,
      blockInactiveUnpairedHint:
        "Tip: this phone is currently unpaired. On PC open Settings → Mobile Guard → 'Re-Pair Phone' (or 'Pair Mobile Guard') and scan that PAIR QR here.",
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
        "Incoming machine ID matches the already-active PC. If you just confirmed handover but lost the code (e.g. page reloaded), re-scan the exact same original HANDOVER QR to re-show it — or use 'Undo Last Handover' below to restart cleanly. If pairing keys diverged instead, use Re-Pair on this PC.",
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
      blockUnbroadcastBurnTitle: "UNCONFIRMED TRANSACTION — BURN SYNC BLOCKED",
      blockUnbroadcastBurnDesc:
        "This receipt lacks the authenticated on-chain confirmation flag (uncached RPC committed with >= 6 confirmations). Refusing to delete the shadow key patch; use Retry on desktop if the tx is pending, unknown, or dropped.",
      blockConflictingBackupTitle: "CONFLICTING VAULT PATCH BLOCKED",
      blockConflictingBackupDesc:
        "A different encrypted vault patch already exists for this lock_args or (variant, index). Refusing to overwrite shadow backup history.",
      blockSaltMismatchTitle: "KEYSTORE KDF SALT MISMATCH",
      blockSaltMismatchDesc:
        "Incoming patch uses a different keystore KDF salt (passphrase was rotated or wrong wallet). Re-pair first.",
      burnTitle: (i) => `Sync Burn Receipt · Vault #${i}`,
      burnIdempotentNote:
        "Burn receipt already archived on phone — tap below to re-show the same 6-digit BURN code.",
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
      howToUseTitle: "How to use & tips",
      howToUseStep1:
        "Open this Guard page first (via the PC's LAN entry QR or an HTTPS URL). System Camera cannot handle woov:// business QRs.",
      howToUseStep2:
        "Tap Open Camera and point at the desktop QR, or use Photo / Album or paste the URI text.",
      howToUseStep3:
        "Review and confirm on phone, then type the 6-digit code shown at the top into the PC dialog.",
      howToUseStep4:
        "Keep the same browser address so phone storage persists, and save shadow backups to Files regularly.",
      manageToolsTitle: "Backup files & state management",
      unpairedHint:
        "Scan a Pair QR from PC Settings → Mobile Guard. If PC still shows 'Paired' from an earlier setup whose phone data was cleared, click 'Re-Pair Phone' there.",
      vaultLabel: "Vault",
      backupAuthOk: "Encrypted backup verified — tap below to save",
      codeReadyHint: "Saved — enter the 6-digit code at the top on your PC.",
      scanNextBtn: "Scan Next QR",
      showTechDetails: "Technical details",
      handoverRevAlignNote: (inc, next) =>
        `Revision alignment: new PC is at v${inc} (ahead of phone). Confirming this handover automatically aligns phone to v${next}. Previous binding is kept so you can undo if needed.`,
      undoHandoverBtn: "Undo Last Handover (Restore Previous PC)",
      resetGuardConfirmTitle: "Erase all Guard state on this phone?",
      resetGuardConfirmDesc:
        "This permanently deletes local shadow key patches, approved-digest double-sign history and pairing keys from this browser. Any shadow patch not exported to a file cannot be recovered! Export Guard State / .woov first if unsure.",
      resetGuardConfirmBtn: "Yes, Erase Everything",
      importGuardConfirmTitle: "Replace current Guard state with imported file?",
      importGuardConfirmDesc:
        "Importing replaces the active PC binding, double-sign approval records and shadow patches on this phone. Importing an OLDER export can roll back double-sign protection! Continue only when restoring a lost or wiped phone browser.",
      importGuardConfirmBtn: "Confirm Import & Replace",
      importGuardInvalidErr: (detail) => `Invalid Guard state file: ${detail}`,
      cancelBtn: "Cancel",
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
      securityBadge: "Argon2id + AES-256-GCM · Rust 纯后端隔离 · 签后本机私钥删除与零化",
      tabCreate: "创建密钥库",
      tabUnlock: "解锁金库",
      tabImport: "导入 .woov 备份",
      createTitle: "为 WOOV 设置加密保护密码",
      createSub:
        "仅限 Testnet / Devnet 技术预览，请勿存放真实长期资产。所有一次性私钥独立随机生成并用 Argon2id + AES-256-GCM 加密存盘（~/.woov/keystore.enc，0600），不进入 WebView；签发即从本机活跃密钥库删除并 zeroize（旧备份/快照仍可能保留可解密旧密文，地址绝不可复用）。",
      unlockTitle: "解锁 WOOV 加密密钥库",
      unlockSub:
        "输入密码，仅在 Rust 后端内存中解密可用签名密钥（已禁用 core dump，签完即 zeroize 清零）。",
      importTitle: "导入 / 恢复 .woov 备份",
      importSub:
        "选择加密的 `.woov` 备份文件并输入其备份密码。若本机尚无密钥库则直接恢复；若已有本地密钥库则按 lock_args 安全合并，绝不静默覆盖。",
      backupPassphraseLabel: "备份文件密码（.woov 密码）",
      localPassphraseLabel: "当前本地密钥库密码（合并必需）",
      missingLocalPassErr: "请输入当前本地密钥库密码，以便在合并时保护本机已有金库与私钥。",
      importLocalMergeHint:
        "本机已存在本地密钥库。合并会保留本地独有的未烧毁私钥与已有烧毁记录。请输入当前本地密码以解锁本地库进行合并；合并后仍使用当前本地密码。",
      passphraseLabel: "金库密码（至少 12 位）",
      passphrasePlaceholder: "请输入高强度密码（至少 12 位）...",
      confirmLabel: "确认密码",
      confirmPlaceholder: "再次输入密码...",
      createBtn: "创建加密密钥库",
      unlockBtn: "解锁进入 WOOV",
      backupFileLabel: "加密 .woov 备份",
      chooseFileBtn: "选择 .woov 文件",
      backupPastePlaceholder: '粘贴加密 `.woov` JSON 备份（`"format": "woov-keystore"`）...',
      importBtn: "验证并导入备份",
      passphraseTooShort: "密码长度至少需要 12 位字符",
      unlockPassphraseLabel: "密钥库密码",
      strengthLabel: "强度",
      strengthWeak: "弱",
      strengthFair: "一般",
      strengthStrong: "强",
      strengthPq: "抗量子级",
      passphraseLengthCount: (n) => `${n} / 12+ 位`,
      passphraseMismatch: "两次输入的密码不一致",
      missingBackupErr: "请先选择或粘贴加密的 .woov 备份内容",
      creatingBusy: "正在派生 Argon2id 密钥并创建加密库...",
      unlockingBusy: "正在校验密码并解密密钥库...",
      importingBusy: "正在验证备份并安全导入...",
      createdOk: "已创建加密 WOOV 密钥库",
      unlockedOk: "WOOV 密钥库已解锁",
      importRestoredOk: (count, quarantined) =>
        `已将 ${count} 个金库从加密备份恢复为新的本地密钥库（本地密码即备份密码）。其中 ${quarantined} 个恢复的私钥已进入链上核对隔离，在线核对与确认前不可签名；恢复不等于已备份到 Mobile Guard。`,
      importMergedOk: (added, alreadyPresent, preservedLocalOnly, burnApplied, quarantined, snapshotSaved) =>
        `已按 lock_args 安全合并：新增 ${added} 个金库，${alreadyPresent} 个本地已有金库保持不动，按备份烧毁记录擦除本地私钥 ${burnApplied} 个，保留 ${preservedLocalOnly} 个本地独有未烧毁金库（当前共 ${quarantined} 个密钥处于链上核对隔离中）。本地密码不变；合并导入不等于已备份到 Mobile Guard。${snapshotSaved ? "写盘前的加密快照已保存在 keystore.enc 同级的 backups/ 目录。" : "未改写密钥库文件，本地原库字节不变。"}`,
      importMergedPairHint:
        "新合入的金库尚未备份到你的手机。如需可验证地归档到当前配对手机，请先完成 Handover（若处于待交接状态），然后在设置中使用“重新配对手机”（PAIR QR 会附带包含新金库的完整更新密钥库）——单金库增量 BACKUP 码可能与手机旧增量补丁槽位冲突。",
      lockedOk: "WOOV 已锁定，内存密钥已 zeroize 清零",
    },
    badge: {
      funded: "可用",
      unused: "待注资",
      pending: "确认中",
      burned: "已归档",
      keyErased: "私钥已擦除",
      pendingBackup: "待备份",
      backupRequired: "需先备份",
      guardBackedUp: "Guard 已备份",
      localBackupVerified: "本地 .woov 已验",
      diskOnlyUnbacked: "仅本机（未备份）",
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
      burnedPendingSub: "本机活跃私钥已删除并零化 · 交易尚未确认上链，冻结交易与恢复材料完整保留（可重推）",
      burnedConfirmedSub: "交易已无缓存链上确认（≥ 6 个区块） · 可按需归档 Guard 回执",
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
      networkSub: "切换 CKB Pudge Testnet 公网与本地 offckb Devnet · 仅限技术预览，请勿存放真实长期资产",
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
      keystoreTitle: "Per-Vault 加密密钥库与签后本机擦除",
      keystoreSub: (active, burned) =>
        `Argon2id + AES-256-GCM (0600) · ${active} 把可用密钥，${burned} 把已从本机活跃库删除并零化`,
      keystoreCipher: "AES-256-GCM + zeroize",
      exportBackupBtn: "导出 .woov 备份",
      importBackupBtn: "导入 .woov",
      lockNowBtn: "立即锁定",
      changePassTitle: "修改密钥库密码",
      changePassSub: "生成全新 Argon2id 盐值与 AES-GCM 随机数重新加密 ~/.woov/keystore.enc",
      currPassPlaceholder: "当前密码",
      newPassPlaceholder: "新密码（至少 12 位）",
      confirmPassPlaceholder: "确认新密码",
      changePassBtn: "更新密码",
      importModalTitle: "导入加密 .woov 备份",
      importModalSub:
        "按 lock_args 安全合并（绝不覆盖本地金库）：本地独有的未烧毁私钥一律保留，本地烧毁记录绝不复活；写盘前会生成并校验合并前加密快照。新导入的私钥需进入链上核对隔离，且本次合并不代表已备份到 Mobile Guard。本地密钥库密码不变。",
      v1LegacyNote: "旧版 v1（RFC 8391）仅用于教学对照与历史恢复；新资金金库请使用 v2 WOTS+C。",
      v1CreateDisabledHint: "旧版 v1 已停止新建资金金库，请切换至 v2 WOTS+C（292 B）。",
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
      fullSweepBadge: "全额扫空并永久销毁此金库私钥（无找零）",
      destLabel: "收款地址",
      vaultRelayBtn: "金库接力（转入新 PQ 金库）",
      vaultRelayCreated: (i) => `已新建并填入抗量子金库 #${i} 作为接力收款地址`,
      feeModeLabel: "矿工费与签名模式",
      selfPaidTitle: "保险库自付（All）",
      selfPaidSub: "RFC PR #446 Proposal 0x00 · 动态节点费率档位，预检通过后才擦除本机私钥（卡池不可重签加费）",
      allFeeTierLabel: "All 模式矿工费率档位",
      allFeeLow: "低",
      allFeeNormal: "标准",
      allFeeHigh: "高",
      allFeeCustom: "自定义 sh/KB",
      allFeeCustomPlaceholder: "例如 2000",
      allFeeQuoteSummary: (rate, feeCkb, feeSh, bytes) =>
        `${rate} sh/KB · ${feeCkb} CKB (${feeSh} sh) · ${bytes} B`,
      nonPqDestWarning:
        "目标地址非抗量子金库：转入普通 secp256k1 地址将终止抗量子保护，且 All 模式外部转出一旦卡内存池将无法 RBF/自付 CPFP 救援。",
      lateDepositAlert: (amountCkb) =>
        `高危警报：已销毁的一次性 WOTS 地址新收到 ${amountCkb} CKB！严禁二次签名（会泄露私钥哈希链），发送已强制禁用。`,
      sweepAllBurnCta: "全额扫空并永久销毁此金库私钥（无找零）",
      partialTitle: "外部代付（支持加速）",
      partialSub: "Partial 0x01 · 手续费与 D1 摘要解耦，重启后改费仍可用同一个 6 位码发出或加速",
      partialRecommendedBadge: "推荐",
      partialFeeMissingNotice:
        "Partial Sighash 模式需要您自己在「设置」中填写外部 Secp256k1 手续费代付私钥（仅存内存）。",
      goToSettings: "前往设置填写",
      initFeeLabel: "初始费率 (shannons/KB，最低 1,000)",
      feeRateHint:
        "手续费按实际序列化交易字节数 × 费率计算，且不低于 1,000 sh/KB 或节点 min_fee_rate；绝对手续费将在下一步确认页展示。",
      feeLowLabel: "最低 1,000",
      feeStdLabel: "标准 2,000",
      feeFastLabel: "快速 5,000",
      nextBtn: "下一步",
      backBtn: "返回修改",
      holdToSignIdle: "按住 1.2 秒确认单次签名",
      holdToSignHolding: "继续按住，即将签署...",
      receiptAmount: "转出金额",
      receiptRecipient: "收款方",
      receiptFee: "矿工费",
      receiptFeeSponsor: (s, rate) => `外部代付 · ${s} shannons（${rate} sh/KB）`,
      receiptFeeVault: (ckb) => `${ckb} CKB (Vault 扣除)`,
      receiptScheme: "签名格式",
      receiptDigest: "签名摘要",
      burnWarning: (i) => `仅限 Testnet/Devnet 预览。签名后立即从本机活跃密钥库删除保险库 #${i} 私钥（早于链上确认），All 模式若卡内存池无法重签加费；地址花过后绝不可复用收款。`,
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
      targetRateEstimate: (rate, size) => `预估目标费率：约 ${rate} sh/KB（按约 ${size} B 交易体积估算）`,
      policyHint:
        "免重签提费仅在节点内存池 RBF 策略允许范围内有效：需节点开启 RBF（min_rbf_rate > min_fee_rate），新手续费须覆盖被替换交易费用及 min_rbf_rate×字节数的递增费用，且不得引入未确认新输入或超出替换数量/后代限制；WOTS 签名本身保持有效。",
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
      minInitFeeErr: "初始费率需为不低于 1,000 shannons/KB 的整数",
      partialFeeChangedErr: (prev, next) =>
        `签名前手续费预报价由 ${prev} 变为 ${next} shannons，本次未签名；请返回重新核对最新手续费后再确认。`,
      invalidFeeInputErr: "请输入不低于 1,000 shannons 的整数手续费",
      partialKeyMissingErr: "使用 Partial Sighash 前，请先在设置中填写外部代付私钥。",
      signingAndBurning: (i) => `正在签名并移除本机活跃私钥：保险库 #${i}...`,
      broadcastingPartial: "正在使用外部代付私钥广播 Partial Sighash 交易...",
      waitingCommit: "正在估算 Cycles 并等待链上确认...",
      broadcastPreviewPartialOk: (bytes) =>
        `已签发并冻结 ${bytes} B 签名，交易确认中（可在节点 RBF 策略允许范围内免重签加速）`,
      broadcastPreviewCommittedOk: (hash) => `转出交易已签名并上链确认：${hash}`,
      broadcastOk: (st, hash, cycles) =>
        st === "confirmed_on_chain"
          ? `交易已无缓存确认上链（≥ 6 个区块）：${hash}（${cycles} cycles）`
          : `已提交 RPC / 尚未达到 BURN 清理确认条件（当前状态：${st}）：${hash}（${cycles} cycles）`,
      postSignBroadcastError: (err) =>
        `签发后本机私钥已按设计删除，但广播/RPC 步骤未完成。冻结交易与签名见证已完整落盘——请使用「重推」（绝不二次签名）或导出已签 HEX 自救。错误：${err}`,
      broadcastPartialOk: (st, hash, fee, rate, cycles) =>
        `交易已广播 (${st})：${hash} · 手续费 ${fee} shannons（${rate} sh/KB）· ${cycles} cycles`,
      newFeeTooLowErr: (nextFee, currFee) =>
        `新矿工费 (${nextFee} shannons) 必须高于当前 (${currFee} shannons)`,
      missingPartialPayloadErr: "缺少已冻结的 Partial Sighash 载荷，无法加速。",
      previewBumpOk: (st, bytes, fee) =>
        `交易加速成功 (${st})！复用同一份 ${bytes} B 冻结签名，矿工费提升至 ${fee} shannons。`,
      bumpingFeeBusy: (fee) => `正在复用冻结签名将矿工费提升至 ${fee} shannons...`,
      bumpSuccessOk: (st, hash, cycles, fee, rate) =>
        `交易加速成功 (${st})：${hash} · 手续费 ${fee} shannons（${rate} sh/KB）· ${cycles} cycles`,
      bumpNoPoolConflictOk: (fee, rate) =>
        `交易已提交（上一笔交易不在本节点待确认内存池中，不保证 RBF 替换关系）· 手续费 ${fee} shannons（${rate} sh/KB）`,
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
      step1SubAll: "RFC PR #446 提案（锁定整笔交易）",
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
      sectionTitle: "Mobile Guard（手机备份与防误签）",
      sectionSub:
        "防误操作与加密影子备份工具，不是硬件钱包，也不能在电脑被恶意软件完全控制时充当可靠 2FA。在两台电脑软件诚实时可拦截人为多机重签，并在已配对模式保管影子备份（PC 端同样持有对称配对密钥）。",
      deviceNameLabel: "本机名称",
      saveNameBtn: "保存名称",
      deviceIdLabel: "本机 ID",
      revisionLabel: "同步版本",
      pendingBackupsLabel: "待确认备份",
      unsyncedBurnsLabel: "待同步烧毁",
      pairBtn: "配对 Mobile Guard",
      repairBtn: "重新配对手机",
      repairPassTitle: "输入当前密码以重新配对 / 重同步",
      repairPassSub:
        "Route-A 防护：更换或重同步活跃 Mobile Guard 配对关系需先校验当前密钥库密码。",
      repairPassLabel: "当前密钥库密码",
      repairPassConfirmBtn: "校验密码并生成配对码",
      routeABoundaryNote:
        "Route-A 边界：防误操作与影子备份工具，非抗恶意软件硬件 2FA。已启用单会话 5 次失败锁定与密码门槛重配对。",
      backupWizardTitle: (i) => `解锁保险库 #${i} 收款权限`,
      backupWizardSub:
        "复制收款地址或转出资金前，请选择此一次性金库的备份保护方式。",
      wizardPairGuardTitle: "1. 配对 Mobile Guard（推荐）",
      wizardPairGuardSub: "将加密影子备份保存至手机并开启防误签审批。",
      wizardLocalBackupTitle: "2. 导出并校验 .woov 备份",
      wizardLocalBackupSub: "下载加密 .woov 文件，重新选择并用密码解密校验后解锁。",
      wizardLocalExportBtn: "下载 .woov",
      wizardLocalVerifyBtn: "校验 .woov 并解锁",
      wizardLocalFileLabel: "重新选择已导出的 .woov JSON",
      wizardLocalPassLabel: "密钥库密码",
      wizardDiskOnlyTitle: "3. 高级跳过：仅本机存储（风险自负）",
      wizardDiskOnlySub: "不创建任何备份，磁盘损坏将永久丢失资产。输入 DISK ONLY 确认。",
      wizardDiskOnlyPlaceholder: "输入 DISK ONLY",
      wizardDiskOnlyConfirmBtn: "确认承担未备份风险",
      localBackupVerifiedOk: "本地 .woov 备份校验通过，金库收款已解锁。",
      diskOnlyUnlockedOk: (i) => `保险库 #${i} 已以「仅本机（未备份）」状态解锁。`,
      handoverBtn: "交接为主力电脑",
      resyncBtn: "重新同步手机",
      openCompanionBtn: "打开手机页面",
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
        "本机私钥已删除，交易尚未确认上链。重推按字节原样发送已冻结的完整签名交易（绝不二次签名），也可导出 HEX 离线备份。",
      retryWithNewSponsorBtn: "重选 Sponsor 重推（复用原 WOTS 签名）",
      exportTxHexBtn: "导出已签交易 HEX",
      exportTxHexOk: (f) => `已保存已签交易 HEX 到 ${f}`,
      missingFrozenTxHexErr: "本机已无法重建完整已签交易 HEX（旧记录可能此前已清理）。",
      retryBroadcastErrorKept: (err) =>
        `重推未成功——冻结交易与恢复材料均未删除，也未触发二次签名。${err}`,
      modalPairTitle: "配对 WOOV Mobile Guard",
      modalPairSubInline:
        "用手机裁判端扫描下方二维码（已内嵌精简加密 .woov 底座），再输入手机显示的 6 位 PAIR 确认码。",
      modalPairSubExternal:
        "用手机 Guard 页面内的扫码功能扫此码，确认基础备份后，把手机上显示的 6 位码填到下方。",
      modalPairLanHint:
        "提示：请保持本弹窗打开——手机在 Guard 页面内扫配对码后，可直接点「从电脑获取基础 .woov」自动拉取并校验基座密文；只有手机无法打开本机局域网页面时才需用下方「导出基座 .woov」手动传输。",
      repairHint:
        "若手机清理了浏览器数据、重置了状态，或想在这台电脑保持活跃的情况下换绑新手机，点击「重新配对手机」。中途取消不会影响当前已配对状态。",
      preparingGuardQr: "正在生成 Mobile Guard 二维码…",
      verifyingCodeBusy: "正在校验 6 位确认码…",
      invalidPairCodeErr:
        "6 位 PAIR 确认码不正确。请确认手机显示的是本机当前最新配对二维码对应的确认码后重试。",
      invalidBackupCodeErr:
        "6 位 BACKUP 确认码不正确，请核对手机上的确认码后重试。",
      invalidBurnCodeErr:
        "6 位 BURN 确认码不正确，请核对手机上的确认码后重试。",
      invalidHandoverCodeErr:
        "6 位 HANDOVER 确认码不正确，请核对手机上的确认码后重试。",
      modalBackupTitle: (i) => `影子备份 · 保险库 #${i}`,
      modalBackupSub:
        "用手机 Guard 页面扫此码保存加密备份，再把手机上的 6 位确认码填到下方即可解锁收款。",
      modalBurnTitle: (i) => `同步烧毁回执 · 保险库 #${i}`,
      modalBurnSub:
        "仅在无缓存节点 RPC 确认已上链且 ≥ 6 个区块后生成。手机扫码归档回执并移除影子私钥补丁，再输入 6 位确认码。",
      modalHandoverTitle: "交接活跃主机权限至本机",
      modalHandoverSub:
        "用已配对的旧手机扫此码，把主力权限转到本机，再输入手机上的 6 位确认码。",
      codeInputLabel: "输入手机上显示的 6 位确认码",
      codeInputPlaceholder: "例如 123 456",
      confirmCodeBtn: "校验 6 位确认码",
      copyUriBtn: "复制链接",
      skipForNowBtn: "暂不同步",
      sendApproveTitle: "Mobile Guard 签发审批（强制）",
      sendApproveSub: "请用已配对手机扫码获取 6 位 APPROVE 码。仅防误操作，不能防御已完全控制本机的恶意软件：手机显示的地址/金额由本机传入、未与签名摘要重算绑定，请同时在此核对。",
      sendApproveInputPlaceholder: "输入手机 6 位 APPROVE 码",
      sendApproveRequiredHint: "输入手机端 6 位 APPROVE 确认码后，点击下方「确认并签发」按钮或直接按回车。",
      sendApproveReadyHint: "已输入 6 位确认码：点击「确认并签发」或按回车完成签名（若确认码错误不会消耗私钥）。",
      sendApproveConfirmBtn: "确认并签发",
      sendApproveInvalidCodeErr:
        "6 位 APPROVE 确认码不正确，请核对手机端显示的验证码后重试（保险库私钥未被消耗，可继续签名）。",
      sendApproveRetryQrBtn: "重新生成审批二维码",
      lockIntentHint:
        "请先仔细核对收款地址与金额。此时尚未向手机展示确认码——返回或关闭窗口，电脑与手机都保持「待用 READY」。",
      lockIntentHoldIdle: "按住 1.2 秒锁定交易草案并生成手机确认码",
      lockIntentHoldHolding: "继续按住，即将锁定草案...",
      heroLockedIntentTitle: "已锁定交易草案（等待输入 6 位确认码）",
      heroLockedIntentSub: (destShort, modeLabel, digestShort) =>
        `${destShort} · ${modeLabel} · 摘要 ${digestShort}。随时重开继续发送，摘要不会漂移。`,
      resumeLockedSweepBtn: "继续已锁定交易",
      intentLockedStripTitle: "交易草案已单向锁定（D1 已固化）",
      intentLockedStripSub:
        "输入与 D1 摘要已落盘冻结在本机。现在关掉 App 也完全安全——下次打开直接继续输入手机的 6 位确认码即可发出。",
      closeAndResumeLaterBtn: "暂不发送（下次打开可随时继续）",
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
      exportBaseFirstBtn: "导出基座 .woov",
      companionGuideTitle: "手机端怎么用？（为什么不能用自带相机直接扫）",
      companionUrlLabel: "手机 Guard 网页地址（在手机浏览器打开 ?mode=guard）",
      copyCompanionUrlBtn: "复制地址",
      companionWhyNotCamera:
        "业务码是 woov:// 链接，请在手机 Guard 页面内扫码（不要用系统相机直扫业务码），再把 6 位码输回电脑。",
      companionStep1:
        "把 apps/wots-vault/dist 部署到任意 HTTPS 静态托管（如 GitHub Pages、Vercel），手机浏览器打开 https://<域名>/?mode=guard。",
      companionStep2:
        "配对一次后，日常备份 / 签发 / 烧毁都在该手机页面内扫码完成。",
      companionStep3:
        "不方便扫码时，点「复制链接」把文本发到手机，粘贴进页面的链接输入框。",
      companionStep4:
        "同一台电脑自测也可以用 http://localhost:1420/?mode=guard。",
      companionHttpsNote:
        "手机页面需为 HTTPS（或 localhost）。建议定期在手机上保存 .woov 影子备份到文件/iCloud。",
      qrTooBigTitle: "二维码内容超出单码容量上限",
      qrTooBigHint: "请点击「复制链接」，将文本粘贴到手机 Guard 页面的链接输入框处理。",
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
      lanConnectTitle: "手机还没打开 Guard 页面？扫码打开（局域网）",
      lanQrLabel: "局域网 Mobile Guard 页面入口二维码",
      lanEntryQrBadge: "用手机自带相机扫",
      lanStep1:
        "手机与电脑连同一 Wi-Fi，用手机自带相机扫左侧二维码。",
      lanStep2:
        "若提示证书风险，点「高级 → 继续前往」（iPhone：「显示详细信息 → 访问此网站」）。",
      lanStep3:
        "进入 Guard 页面后，在页面内扫电脑上的业务二维码即可。",
      lanUrlLabel: "局域网 Guard 地址",
      lanManualUrlHint: "未自动探测到局域网 IP —— 可在下方手动填写电脑局域网 IP（需与手机同一网络）。",
      lanRefreshBtn: "刷新 IP",
      lanCompactHint:
        "用手机相机扫此码打开 Guard 页面，再在页面内扫上方的业务二维码。",
      lanModalToggle: "手机还没打开 Guard 页面？显示局域网入口码",
      lanManualToggle: "手动改地址 / 切换网卡 IP",
      lanOpenEntryBtn: "显示入口码",
      lanHideEntryBtn: "收起",
      step1Scan: "手机扫码",
      step2Confirm: "手机确认",
      step3Code: "输入 6 位码",
      advancedSettingsToggle: "换机交接与手机丢失恢复",
      externalHostingToggle: "外部 HTTPS 托管（跨网络 / 异地使用）",
      restoredChainConfirmBtn: "确认链上状态并解锁本保险库（仅限当前网络）",
      restoredChainConfirmHint:
        "在线核对在当前网络脚本上未发现该库被花费，但链上查询无法证明它未在其他电脑签署过未广播交易。请先核对链上历史与你的记录再点击确认——解锁仅对这一个保险库和当前网络脚本生效并落盘持久化。",
      restoredChainConfirmedOk: "已确认本保险库在当前网络的链上状态，本地签名已解锁（仅限当前网络）。",
    },
    mobile: {
      title: "WOOV Mobile Guard",
      subtitle: "加密影子备份 · 防止重复签名",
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
      itpWarning: "浏览器缓存可能被系统清理，请定期保存 .woov 影子备份文件。",
      attachBaseBtn: "附加基础 .woov",
      exportStateBtn: "导出裁判状态",
      importStateBtn: "导入裁判状态",
      resetGuardBtn: "清空重置",
      scannerTitle: "扫描桌面端二维码",
      startCameraBtn: "打开摄像头扫码",
      stopCameraBtn: "停止扫码",
      scanPhotoBtn: "拍照识别",
      pastePlaceholder: "或直接粘贴 woov://guard/... URI",
      processUriBtn: "解析 URI",
      cameraError: (e) => `无法打开摄像头：${e}。请改用「拍照识别」或粘贴 URI。`,
      noQrInPhoto: "图片中未检测到有效二维码。",
      codeCardTitle: (d) => `${d} 6 位确认码`,
      codeCardHint: "请将以下 6 位数字输入到 WOOV 桌面端完成确认。",
      dismissBtn: "完成",
      pairTitle: "配对新主力电脑",
      pairRepairTitle: "重新配对此电脑",
      pairRebindNote:
        "手机当前已绑定这台电脑。确认后将配对密钥更新为本次最新二维码的密钥，已保存的影子备份与审批记录均会保留。",
      pairIdempotentNote:
        "手机已完成本次配对——正在重新显示同一组 PAIR 码（无需再次拉取基座 .woov）。",
      handoverIdempotentNote:
        "交接已保存在本手机——正在重新显示同一组 HANDOVER 码，请在新电脑上输入以完成交接。",
      pairStateChangedRetryErr:
        "本手机的配对状态刚刚发生变化（可能在另一个标签页操作过），请核对更新后的页面提示后重试。",
      handoverStateChangedRetryErr:
        "本手机的活跃主机或交接状态已变化，请重新核对页面提示后再确认。",
      pairInlineOk: "二维码已内嵌精简加密基础 .woov 快照。",
      pairNeedBase:
        "配对还需要基座 .woov 文件：可从电脑直接获取，或选择已导出的 .woov 文件。",
      fetchBaseFromPcBtn: "从电脑获取基础 .woov",
      fetchBaseFromPcFailed:
        "未能从当前网页所在服务器获取基础 .woov。请确认手机是通过电脑上的局域网入口二维码打开本页，且电脑端配对窗口仍在进行（也可手动选择 .woov 文件附加）。",
      fetchBaseNoSessionErr:
        "能连上电脑服务，但电脑端当前没有正在进行的配对会话。请在电脑上重新打开「配对 Mobile Guard」（或丢失手机恢复）二维码弹窗并保持打开，再点一次获取；也可手动附加 .woov 文件。",
      fetchBaseTimeoutErr:
        "从电脑获取基座 .woov 超时。请确认手机与电脑在同一 Wi-Fi（未开 5G / VPN 隔离）且电脑配对弹窗保持打开，或改用手动附加 .woov。",
      pairBaseMatched: "基础备份已就位，校验通过",
      pairBaseMismatch:
        "获取或附加的 .woov 与当前配对二维码校验摘要不一致（可能来自之前未关闭的旧配对会话）。请在电脑上重新打开配对弹窗、重新扫最新配对码后再获取。",
      pairConfirmBtn: "绑定主机并显示 PAIR 码",
      backupTitle: (i) => `加密影子备份 · 保险库 #${i}`,
      backupIdempotentNote: "该备份已保存过，下面重新显示相同确认码。",
      backupConfirmBtn: "保存加密增量并显示确认码",
      approveTitle: (i) => `批准单次签发 · 保险库 #${i}`,
      approveIdempotentNote: "相同交易此前已批准过，重新显示同一组确认码。",
      approveConfirmBtn: "批准单次签发",
      approveWarn:
        "确认后将在软件诚实前提下把该金库绑定到这一笔摘要。边界提示：上方地址与金额来自电脑二维码字段，手机未用交易重算摘要核对；本工具防误操作，不能防御已完全控制电脑的恶意软件。",
      blockInactiveTitle: "非活跃旧电脑已被拦截",
      blockInactiveDesc: (inc, act) =>
        `请求来自 ${inc}，但当前唯一活跃主机为 ${act}。拒绝签发审批码！`,
      blockInactiveUnpairedHint:
        "提示：本手机当前处于未配对状态。请在电脑「设置 → Mobile Guard」点击「重新配对手机」（或「配对 Mobile Guard」）并在此处扫描新的配对码。",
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
      blockHandoverSamePcDesc:
        "新电脑 ID 与当前已活跃主机相同。若你刚完成交接但误丢了确认码（如页面刷新），请重新扫同一张原交接二维码即可找回确认码，或在下方「撤回上次交接」后重新发起；若配对密钥已不一致，请改用电脑端「重新配对手机」。",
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
      blockUnbroadcastBurnTitle: "交易未确认上链 — 已拦截 BURN 同步",
      blockUnbroadcastBurnDesc:
        "该回执缺少经过认证的链上确认标志（要求无缓存 RPC 查询 committed 且 ≥ 6 个区块确认）。为防止永久锁币，拒绝删除手机影子私钥补丁；若交易 pending、unknown 或被丢弃，请在桌面端重推冻结交易。",
      blockConflictingBackupTitle: "已拦截冲突的保险库备份覆盖",
      blockConflictingBackupDesc:
        "该 lock_args 或 (variant, index) 已存在不同内容哈希的加密备份，拒绝覆盖影子备份记录。",
      blockSaltMismatchTitle: "密钥库 KDF 盐值不匹配",
      blockSaltMismatchDesc:
        "该增量备份使用的 KDF 盐值与手机端不符（可能已修改密码或来自其他密钥库），请先重新配对。",
      burnTitle: (i) => `同步烧毁回执 · 保险库 #${i}`,
      burnIdempotentNote:
        "该烧毁回执此前已归档——点击下方按钮可重新显示同一组 6 位确认码。",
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
      howToUseTitle: "使用说明与小提示",
      howToUseStep1:
        "先用手机打开本 Guard 页面（扫电脑上的局域网入口码或 HTTPS 地址）。业务二维码需在页面内扫，自带相机直扫 woov:// 只会显示文字。",
      howToUseStep2:
        "点上方「打开摄像头扫码」对准电脑屏幕，或用「拍照识别 / 粘贴链接」导入二维码。",
      howToUseStep3:
        "核对信息并点确认后，把页面顶部绿色框里的 6 位数字输入电脑弹窗。",
      howToUseStep4:
        "尽量固定用同一个网址打开本页（手机存储按网址分开），并定期导出影子备份文件留存。",
      manageToolsTitle: "备份文件与状态管理",
      unpairedHint:
        "扫描电脑「设置 → Mobile Guard」里的配对二维码即可绑定。若电脑仍显示旧配对状态（手机数据已丢失/清理），请点击电脑上的「重新配对手机」。",
      vaultLabel: "保险库",
      backupAuthOk: "备份签名验证通过，点击下方保存到本机",
      codeReadyHint: "已处理完成，请把上方 6 位确认码输入电脑。",
      scanNextBtn: "继续扫下一码",
      showTechDetails: "查看校验详情",
      handoverRevAlignNote: (inc, next) =>
        `版本号自动对齐：新电脑当前版本 v${inc} 领先于手机，确认交接后手机版本将自动对齐至 v${next}（已保留原绑定快照，如需撤回可点击恢复）。`,
      undoHandoverBtn: "撤回上次交接（恢复原主力电脑）",
      resetGuardConfirmTitle: "确定清空本手机上的全部裁判数据？",
      resetGuardConfirmDesc:
        "这会永久删除浏览器内的加密影子私钥补丁、已批摘要防双签记录和配对密钥。尚未导出成文件的影子补丁将永久不可恢复！不确定时请先导出裁判状态 JSON 或 .woov。",
      resetGuardConfirmBtn: "确认全部清空",
      importGuardConfirmTitle: "用导入文件覆盖当前裁判状态？",
      importGuardConfirmDesc:
        "导入会覆盖本手机当前绑定的主机、防双签审批记录和影子备份。导入较旧的导出文件可能导致防双签记录回滚！仅在手机浏览器数据丢失/重置后恢复时才建议继续。",
      importGuardConfirmBtn: "确认导入并覆盖",
      importGuardInvalidErr: (detail) => `裁判状态文件无效：${detail}`,
      cancelBtn: "取消",
    },
  },
};
