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
  },
};
