import { GoogleGenAI, Type } from '@google/genai';
import type { ScanType, SecurityClassification, SecurityIssue } from '../src/types/security.ts';

interface ExplanationInput {
  scanType: ScanType;
  classification: SecurityClassification;
  riskScore: number;
  detectedIssues: SecurityIssue[];
  suspiciousIndicators: string[];
  mlSummary: { logisticRegressionScore: number; randomForestScore: number; ensembleScore: number };
}

interface ExplanationOutput {
  analysisExplanation: string;
  recommendedAction: string;
  source: 'gemini' | 'deterministic-fallback';
  unavailableNote: string | null;
}

function buildDeterministicExplanation(input: ExplanationInput): { analysisExplanation: string; recommendedAction: string } {
  const typeLabel = input.scanType === 'url' ? 'web link' : input.scanType === 'upi' ? 'UPI payment request' : 'Android APK package';

  if (input.classification === 'MALICIOUS') {
    const topIssue = input.detectedIssues[0]?.title ?? 'high-severity threat indicators';
    return {
      analysisExplanation: `Static inspection and the machine learning ensemble scored this ${typeLabel} at ${input.riskScore}/100 (MALICIOUS). Primary risk driver: ${topIssue}. ${input.suspiciousIndicators.slice(0, 3).join('; ')}.`,
      recommendedAction:
        input.scanType === 'apk'
          ? 'Do not install this APK file. Delete it from your device downloads immediately and use only official app stores.'
          : input.scanType === 'upi'
            ? 'Do not approve this UPI request or enter your UPI PIN. Block and report the sender inside your UPI app.'
            : 'Do not open this link or enter banking, OTP, or UPI details. Close the message and report it as phishing.',
    };
  }

  if (input.classification === 'SUSPICIOUS') {
    const issueList = input.detectedIssues.map((i) => i.title).slice(0, 2).join(' and ');
    return {
      analysisExplanation: `This ${typeLabel} exhibits elevated risk (${input.riskScore}/100, SUSPICIOUS) due to ${issueList || 'anomalous structural signals'}. While not confirmed malware, multiple fraud indicators require manual verification.`,
      recommendedAction:
        input.scanType === 'apk'
          ? 'Hold off on installing this APK until you verify the developer signature and confirm why sensitive permissions are requested.'
          : input.scanType === 'upi'
            ? 'Verify the payee identity independently before proceeding. Never enter a UPI PIN to receive money or refunds.'
            : 'Avoid entering credentials or payment details unless you independently confirm the domain through official channels.',
    };
  }

  return {
    analysisExplanation: `No malicious signatures, impersonation patterns, or high-risk behavioral combinations were detected in this ${typeLabel} (risk score ${input.riskScore}/100).`,
    recommendedAction:
      'Proceed with standard caution. Verify the recipient or publisher independently, as a SAFE classification does not guarantee complete safety.',
  };
}

export async function generateThreatExplanation(input: ExplanationInput): Promise<ExplanationOutput> {
  const fallback = buildDeterministicExplanation(input);
  const apiKey = process.env.GEMINI_API_KEY?.trim();

  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return {
      ...fallback,
      source: 'deterministic-fallback',
      unavailableNote: 'Gemini AI explanation unavailable (GEMINI_API_KEY not configured); deterministic threat summary displayed',
    };
  }

  const ai = new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });

  // Send only sanitized structural & risk findings (never raw PII, phone numbers, or payment credentials)
  const sanitizedPrompt = {
    scanType: input.scanType,
    classification: input.classification,
    riskScore: input.riskScore,
    mlScores: input.mlSummary,
    detectedIssues: input.detectedIssues.map((i) => ({ severity: i.severity, title: i.title, source: i.source })),
    indicatorCount: input.suspiciousIndicators.length,
    indicators: input.suspiciousIndicators.slice(0, 6),
  };

  try {
    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: `Explain this cybersecurity scan result clearly for an everyday user:\n${JSON.stringify(sanitizedPrompt)}`,
      config: {
        systemInstruction:
          'You are a cybersecurity analyst for a UPI fraud and Android APK security platform. Explain why the scanned target received its classification and risk score in 2-3 clear sentences, followed by 1-2 actionable safety steps. Never claim 100% safety for SAFE results. Do not invent findings not present in the input.',
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            analysisExplanation: {
              type: Type.STRING,
              description: '2-3 concise sentences explaining the detected risks and score.',
            },
            recommendedAction: {
              type: Type.STRING,
              description: 'Clear 1-2 sentence safety recommendation for the user.',
            },
          },
          required: ['analysisExplanation', 'recommendedAction'],
        },
      },
    });

    const rawText = response.text?.trim();
    if (!rawText) {
      return {
        ...fallback,
        source: 'deterministic-fallback',
        unavailableNote: 'Gemini AI returned an empty response; deterministic threat summary displayed',
      };
    }

    const parsed = JSON.parse(rawText) as { analysisExplanation?: string; recommendedAction?: string };
    if (!parsed.analysisExplanation || !parsed.recommendedAction) {
      return {
        ...fallback,
        source: 'deterministic-fallback',
        unavailableNote: 'Gemini AI returned incomplete JSON; deterministic threat summary displayed',
      };
    }

    return {
      analysisExplanation: parsed.analysisExplanation,
      recommendedAction: parsed.recommendedAction,
      source: 'gemini',
      unavailableNote: null,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unknown error';
    return {
      ...fallback,
      source: 'deterministic-fallback',
      unavailableNote: `Gemini AI explanation unavailable (${msg.slice(0, 90)}); deterministic threat summary displayed`,
    };
  }
}
