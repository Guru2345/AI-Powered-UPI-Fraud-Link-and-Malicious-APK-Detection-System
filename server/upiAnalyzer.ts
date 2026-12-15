import type { SecurityClassification, SecurityIssue, UpiTechnicalDetails } from '../src/types/security.ts';
import { runUpiMlEnsemble } from './mlScorer.ts';
import { analyzeUrl } from './urlAnalyzer.ts';

const OFFICIAL_PSP_HANDLES: Record<string, string> = {
  okicici: 'Google Pay (ICICI Bank)',
  okaxis: 'Google Pay (Axis Bank)',
  oksbi: 'Google Pay (SBI)',
  okhdfcbank: 'Google Pay (HDFC Bank)',
  ybl: 'PhonePe (Yes Bank)',
  ibl: 'PhonePe (ICICI Bank)',
  axl: 'PhonePe (Axis Bank)',
  paytm: 'Paytm Payments',
  ptyes: 'Paytm (Yes Bank)',
  ptaxis: 'Paytm (Axis Bank)',
  ptsbi: 'Paytm (SBI)',
  pthdfc: 'Paytm (HDFC Bank)',
  upi: 'BHIM / NPCI',
  apl: 'Amazon Pay (Axis)',
  rapl: 'Amazon Pay (RBL)',
  icici: 'ICICI iMobile',
  sbi: 'SBI YONO',
  axisbank: 'Axis Mobile',
  hdfcbank: 'HDFC PayZapp',
  kotak: 'Kotak Mahindra Bank',
  idfcbank: 'IDFC First Bank',
  barodampay: 'Bank of Baroda',
  federal: 'Federal Bank',
  indus: 'IndusInd Bank',
  jio: 'JioPay',
  airtel: 'Airtel Payments Bank',
  waicici: 'WhatsApp Pay (ICICI)',
  waaxis: 'WhatsApp Pay (Axis)',
  wahdfcbank: 'WhatsApp Pay (HDFC)',
  wasbi: 'WhatsApp Pay (SBI)',
  jupiteraxis: 'Jupiter (Axis)',
  sliceaxis: 'Slice (Axis)',
  fampay: 'FamPay',
  ikwik: 'MobiKwik',
  postbank: 'India Post Payments Bank',
};

const IMPERSONATION_TOKENS = [
  'phonepe', 'gpay', 'googlepay', 'paytm', 'bhim', 'npci', 'rbi', 'sbi',
  'hdfc', 'icici', 'axis', 'kotak', 'customercare', 'helpline', 'support',
  'kyc', 'refund', 'cashback', 'reward', 'official', 'verification', 'govt',
];

const FRAUD_NOTE_KEYWORDS = [
  'refund', 'cashback', 'prize', 'lottery', 'reward', 'kyc', 'verify',
  'claim', 'winner', 'bonus', 'receive', 'credit', 'pin', 'approve to get',
  'enter pin', 'urgent', 'blocked', 'unlock', 'compensation',
];

export interface UpiAnalysisOutput {
  normalizedTarget: string;
  classification: SecurityClassification;
  riskScore: number;
  detectedIssues: SecurityIssue[];
  suspiciousIndicators: string[];
  unavailableChecks: string[];
  mlBreakdown: ReturnType<typeof runUpiMlEnsemble>;
  technicalDetails: UpiTechnicalDetails;
}

export async function analyzeUpiPayload(rawPayloadInput: string): Promise<UpiAnalysisOutput> {
  const rawPayload = rawPayloadInput.trim();
  if (!rawPayload) {
    throw new Error('Empty UPI payload. Provide a upi:// payment link, QR string, or UPI VPA ID.');
  }

  let action: UpiTechnicalDetails['action'] = 'unknown';
  let params = new URLSearchParams();
  let bareVpaMode = false;

  if (/^upi:\/\//i.test(rawPayload)) {
    let parsedUpi: URL;
    try {
      parsedUpi = new URL(rawPayload);
    } catch {
      throw new Error('Malformed UPI URI format.');
    }
    const hostAction = parsedUpi.hostname.toLowerCase();
    if (hostAction === 'pay') action = 'pay';
    else if (hostAction === 'collect') action = 'collect';
    else if (hostAction === 'mandate') action = 'mandate';
    params = parsedUpi.searchParams;
  } else if (/^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$/.test(rawPayload)) {
    bareVpaMode = true;
    action = 'vpa-only';
    params.set('pa', rawPayload);
  } else if (/pa=/i.test(rawPayload)) {
    action = 'pay';
    params = new URLSearchParams(rawPayload.replace(/^\?/, ''));
  } else {
    // Check if QR payload was actually an HTTP phishing link pretending to be a payment QR
    if (/^https?:\/\//i.test(rawPayload)) {
      const urlAnalysis = await analyzeUrl(rawPayload);
      return {
        normalizedTarget: urlAnalysis.normalizedTarget,
        classification: urlAnalysis.classification === 'SAFE' ? 'SUSPICIOUS' : urlAnalysis.classification,
        riskScore: Math.max(urlAnalysis.riskScore, 45),
        detectedIssues: [
          {
            id: 'qr-redirects-to-web-url',
            severity: 'high',
            title: 'Payment QR Encodes Web URL Instead of Standard UPI URI',
            detail: 'Legitimate UPI payment QRs start with "upi://pay?". Web links embedded in payment QRs can lead to credential harvesting or malicious APK downloads.',
            source: 'UPI QR Payload Inspector',
          },
          ...urlAnalysis.detectedIssues,
        ],
        suspiciousIndicators: [
          'QR payload is an HTTP/HTTPS URL rather than a upi:// scheme',
          ...urlAnalysis.suspiciousIndicators,
        ],
        unavailableChecks: urlAnalysis.unavailableChecks,
        mlBreakdown: urlAnalysis.mlBreakdown,
        technicalDetails: {
          rawPayload,
          action: 'unknown',
          payeeVpa: null,
          vpaHandle: null,
          vpaPsp: null,
          knownPspBrand: null,
          payeeName: null,
          amount: null,
          currency: null,
          transactionNote: null,
          merchantCode: null,
          hasDigitalSignature: false,
          embeddedUrl: urlAnalysis.normalizedTarget,
          embeddedUrlClassification: urlAnalysis.classification,
          impersonationTarget: null,
        },
      };
    }
    throw new Error('Unrecognized UPI format. Expected a "upi://pay?..." link, "upi://collect?...", or VPA like "merchant@okicici".');
  }

  const payeeVpa = params.get('pa')?.trim() || null;
  const payeeName = params.get('pn')?.trim() || null;
  const amount = params.get('am')?.trim() || null;
  const currency = params.get('cu')?.trim() || (bareVpaMode ? null : 'INR');
  const transactionNote = params.get('tn')?.trim() || null;
  const merchantCode = params.get('mc')?.trim() || null;
  const signature = params.get('sign')?.trim() || null;
  const orgId = params.get('orgid')?.trim() || null;
  const embeddedUrl = (params.get('url') || params.get('refUrl'))?.trim() || null;

  let vpaHandle: string | null = null;
  let vpaPsp: string | null = null;
  let knownPspBrand: string | null = null;
  let validVpaSyntax = false;

  if (payeeVpa) {
    const match = payeeVpa.match(/^([a-zA-Z0-9._-]{2,})@([a-zA-Z0-9.-]{2,})$/);
    if (match) {
      validVpaSyntax = true;
      vpaHandle = match[1].toLowerCase();
      vpaPsp = match[2].toLowerCase();
      knownPspBrand = OFFICIAL_PSP_HANDLES[vpaPsp] ?? null;
    }
  }

  const detectedIssues: SecurityIssue[] = [];
  const suspiciousIndicators: string[] = [];
  const unavailableChecks: string[] = [];

  if (!payeeVpa || !validVpaSyntax) {
    detectedIssues.push({
      id: 'invalid-vpa',
      severity: 'high',
      title: 'Missing or Malformed Payee UPI ID (pa)',
      detail: 'The UPI payload lacks a valid "handle@psp" payee address.',
      source: 'UPI Parameter Validator',
    });
    suspiciousIndicators.push('Invalid or missing payee VPA');
  }

  const isCollectOrMandate = action === 'collect' || action === 'mandate';
  if (isCollectOrMandate) {
    detectedIssues.push({
      id: 'upi-collect-mandate',
      severity: 'high',
      title: action === 'collect' ? 'UPI Collect Request (Debits Your Account)' : 'UPI AutoPay Mandate Request',
      detail: 'Approving a collect or mandate request with your UPI PIN sends money OUT of your bank account. Scammers frequently disguise collect requests as "refunds" or "cashback".',
      source: 'UPI Intent Analyzer',
    });
    suspiciousIndicators.push(`UPI ${action.toUpperCase()} request reverses money flow`);
  }

  const unknownOrSuspiciousPsp = validVpaSyntax && !knownPspBrand ? 1 : 0;
  if (unknownOrSuspiciousPsp) {
    detectedIssues.push({
      id: 'unrecognized-psp',
      severity: 'medium',
      title: `Unrecognized UPI PSP Handle (@${vpaPsp})`,
      detail: `The handle "@${vpaPsp}" is not in the standard verified NPCI PSP suffix registry.`,
      source: 'NPCI Handle Registry Check',
    });
    suspiciousIndicators.push(`Unverified PSP handle @${vpaPsp}`);
  }

  const combinedText = `${vpaHandle ?? ''} ${payeeName ?? ''} ${transactionNote ?? ''}`.toLowerCase();
  const matchedImpersonation = IMPERSONATION_TOKENS.filter((tok) => combinedText.includes(tok));
  const impersonationTarget = matchedImpersonation.length > 0 ? matchedImpersonation.join(', ') : null;

  if (matchedImpersonation.length > 0 && !merchantCode && !signature) {
    detectedIssues.push({
      id: 'upi-brand-impersonation',
      severity: 'high',
      title: 'Potential Trust Brand or Support Impersonation',
      detail: `Payee details reference "${matchedImpersonation.join(', ')}" without a verified NPCI merchant code (mc) or cryptographic QR signature.`,
      source: 'UPI Impersonation Classifier',
    });
    suspiciousIndicators.push(`Impersonation keywords in payee identity: ${matchedImpersonation.join(', ')}`);
  }

  const noteLower = (transactionNote ?? '').toLowerCase();
  const matchedFraudNotes = FRAUD_NOTE_KEYWORDS.filter((kw) => noteLower.includes(kw));
  if (matchedFraudNotes.length > 0) {
    detectedIssues.push({
      id: 'upi-social-engineering-note',
      severity: isCollectOrMandate ? 'critical' : 'high',
      title: 'Social Engineering Lure in Payment Note',
      detail: `Transaction note contains classic UPI scam phrasing (${matchedFraudNotes.join(', ')}). Receiving money via UPI NEVER requires entering your UPI PIN.`,
      source: 'UPI Fraud NLP Rules',
    });
    suspiciousIndicators.push(`Fraud lure keywords in note: ${matchedFraudNotes.join(', ')}`);
  }

  const parsedAmount = amount ? Number.parseFloat(amount) : NaN;
  const highOrSuspiciousAmount = !Number.isNaN(parsedAmount) && parsedAmount >= 10000 ? 1 : 0;
  if (highOrSuspiciousAmount) {
    suspiciousIndicators.push(`Pre-filled high transaction amount (${currency ?? 'INR'} ${parsedAmount})`);
  }

  let embeddedUrlClassification: SecurityClassification | null = null;
  let embeddedRiskyUrl = 0;
  if (embeddedUrl) {
    try {
      const urlScan = await analyzeUrl(embeddedUrl);
      embeddedUrlClassification = urlScan.classification;
      unavailableChecks.push(...urlScan.unavailableChecks);
      if (urlScan.classification !== 'SAFE') {
        embeddedRiskyUrl = 1;
        detectedIssues.push({
          id: 'upi-embedded-risky-url',
          severity: urlScan.classification === 'MALICIOUS' ? 'critical' : 'high',
          title: `Risky Embedded Callback/Redirect URL (${urlScan.classification})`,
          detail: `The UPI link references "${urlScan.normalizedTarget}" which scored ${urlScan.riskScore}/100.`,
          source: 'Embedded URL Scanner',
        });
        suspiciousIndicators.push(`Risky embedded URL: ${urlScan.normalizedTarget}`);
      }
    } catch {
      embeddedRiskyUrl = 1;
      suspiciousIndicators.push(`Malformed embedded URL parameter: ${embeddedUrl}`);
    }
  }

  const hasDigitalSignature = Boolean(signature && orgId);
  if (!bareVpaMode && !hasDigitalSignature) {
    suspiciousIndicators.push('Unsigned UPI payload (no NPCI sign/orgid verification)');
  }

  const vpaNameMismatch =
    vpaHandle && payeeName && !payeeName.toLowerCase().replace(/\s+/g, '').includes(vpaHandle.slice(0, 4)) && matchedImpersonation.length > 0
      ? 1
      : 0;

  unavailableChecks.push('Live NPCI VPA account-holder name resolution requires bank/PSP switch API credentials');

  const mlBreakdown = runUpiMlEnsemble({
    isCollectOrMandate: isCollectOrMandate ? 1 : 0,
    unknownOrSuspiciousPsp: unknownOrSuspiciousPsp || (!validVpaSyntax ? 1 : 0),
    brandImpersonationInVpaOrName: matchedImpersonation.length > 0 && !hasDigitalSignature ? 1 : 0,
    fraudKeywordInNote: matchedFraudNotes.length > 0 ? 1 : 0,
    missingDigitalSignature: hasDigitalSignature || bareVpaMode ? 0 : 1,
    highOrSuspiciousAmount,
    embeddedRiskyUrl,
    vpaNameMismatch,
  });

  let riskScore = mlBreakdown.ensembleScore;
  if (isCollectOrMandate && matchedFraudNotes.length > 0) riskScore = Math.max(riskScore, 90);
  if (embeddedRiskyUrl && matchedImpersonation.length > 0) riskScore = Math.max(riskScore, 86);
  if (detectedIssues.length === 0) riskScore = Math.min(riskScore, 15);
  riskScore = Math.min(100, Math.max(0, riskScore));

  let classification: SecurityClassification = 'SAFE';
  if (riskScore >= 70) classification = 'MALICIOUS';
  else if (riskScore >= 30 || detectedIssues.length >= 2) classification = 'SUSPICIOUS';

  return {
    normalizedTarget: payeeVpa ? `${action === 'vpa-only' ? 'vpa' : `upi://${action}`} · ${payeeVpa}` : rawPayload.slice(0, 120),
    classification,
    riskScore,
    detectedIssues,
    suspiciousIndicators,
    unavailableChecks: Array.from(new Set(unavailableChecks)),
    mlBreakdown,
    technicalDetails: {
      rawPayload,
      action,
      payeeVpa,
      vpaHandle,
      vpaPsp,
      knownPspBrand,
      payeeName,
      amount,
      currency,
      transactionNote,
      merchantCode,
      hasDigitalSignature,
      embeddedUrl,
      embeddedUrlClassification,
      impersonationTarget,
    },
  };
}
