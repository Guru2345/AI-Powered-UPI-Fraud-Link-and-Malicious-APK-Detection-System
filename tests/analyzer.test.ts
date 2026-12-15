import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzeApkBuffer } from '../server/apkAnalyzer.ts';
import { buildSyntheticSampleApk } from '../server/axmlParser.ts';
import { analyzeHtmlPermissionLeaks, buildPermissionLeakFixture } from '../server/permissionLeakAnalyzer.ts';
import { analyzeUpiPayload } from '../server/upiAnalyzer.ts';
import { analyzeUrl } from '../server/urlAnalyzer.ts';

test('URL Analyzer classifies PhonePe impersonation phishing link as MALICIOUS', async () => {
  const result = await analyzeUrl('http://phonepe-kyc-reward.xyz/verify?action=update', {
    skipNetworkProbes: true,
  });
  assert.equal(result.classification, 'MALICIOUS');
  assert.ok(result.riskScore >= 70);
  assert.equal(result.technicalDetails.impersonatedBrand, 'PhonePe');
});

test('URL Analyzer classifies official NPCI site as SAFE', async () => {
  const result = await analyzeUrl('https://www.npci.org.in/', {
    skipNetworkProbes: true,
  });
  assert.equal(result.classification, 'SAFE');
  assert.ok(result.riskScore < 30);
});

test('UPI Analyzer flags collect refund scam as MALICIOUS', async () => {
  const result = await analyzeUpiPayload(
    'upi://collect?pa=phonepe.refunddesk@axl&pn=PhonePe%20Cashback&am=4999&cu=INR&tn=Approve%20PIN%20to%20receive%20refund',
  );
  assert.equal(result.classification, 'MALICIOUS');
  assert.ok(result.riskScore >= 70);
  assert.equal(result.technicalDetails.action, 'collect');
});

test('APK Analyzer detects SMS OTP + Accessibility Trojan in synthetic binary APK', async () => {
  const sample = buildSyntheticSampleApk('suspicious');
  const result = await analyzeApkBuffer(sample.buffer, sample.fileName, 'In-memory test');
  assert.equal(result.classification, 'MALICIOUS');
  assert.ok(result.riskScore >= 70);
  assert.equal(result.technicalDetails.packageName, 'com.phonepe.kyc.reward.helper');
  assert.ok(result.technicalDetails.permissionCombinations.length >= 2);
});

test('APK Analyzer classifies benign signed utility APK fixture as SAFE', async () => {
  const sample = buildSyntheticSampleApk('benign');
  const result = await analyzeApkBuffer(sample.buffer, sample.fileName, 'In-memory test');
  assert.equal(result.classification, 'SAFE');
  assert.ok(result.riskScore < 30);
  assert.equal(result.technicalDetails.packageName, 'com.example.offlinenotes');
});

test('Permission & Data-Leak Analyzer detects Gallery, Camera, GPS, Clipboard, and Exfiltration vectors', async () => {
  const fixture = buildPermissionLeakFixture();
  const leakReport = analyzeHtmlPermissionLeaks(fixture.html, {}, fixture.url, 'synthetic-fixture');
  const detectedTypes = new Set(
    leakReport.exposedDataTypes.filter((d) => d.status === 'DETECTED').map((d) => d.dataType),
  );

  assert.ok(detectedTypes.has('Gallery / Photos & Media'));
  assert.ok(detectedTypes.has('Camera'));
  assert.ok(detectedTypes.has('Location / GPS'));
  assert.ok(detectedTypes.has('Clipboard'));
  assert.ok(detectedTypes.has('Contacts'));
  assert.ok(detectedTypes.has('Credentials & Payment Forms'));
  assert.ok(leakReport.exfiltrationEndpoints.length >= 2);

  const combined = await analyzeUrl(fixture.url, {
    skipNetworkProbes: true,
    permissionLeakOverride: leakReport,
  });
  assert.equal(combined.classification, 'MALICIOUS');
  assert.ok(combined.riskScore >= 86);
});

test('Permission & Data-Leak Analyzer detects reversed attribute order and bare file inputs', () => {
  const htmlA = '<input accept="image/*" type="file">';
  const resA = analyzeHtmlPermissionLeaks(htmlA, {}, 'https://example.test/', 'html-snippet');
  const galleryA = resA.exposedDataTypes.find((d) => d.dataType === 'Gallery / Photos & Media');
  assert.equal(galleryA?.status, 'DETECTED');

  const htmlB = '<input type="file" name="photo">';
  const resB = analyzeHtmlPermissionLeaks(htmlB, {}, 'https://example.test/', 'html-snippet');
  const galleryB = resB.exposedDataTypes.find((d) => d.dataType === 'Gallery / Photos & Media');
  assert.equal(galleryB?.status, 'DETECTED');
});

test('APK Analyzer accurately scores extended JSON APK presets (loan-spyware, fake-bank-overlay, benign-calculator)', async () => {
  const spyware = buildSyntheticSampleApk('loan-spyware');
  const spywareResult = await analyzeApkBuffer(spyware.buffer, spyware.fileName, 'In-memory test');
  assert.equal(spywareResult.classification, 'MALICIOUS');
  assert.equal(spywareResult.technicalDetails.packageName, 'com.instantcash.fastloan.helper');

  const overlay = buildSyntheticSampleApk('fake-bank-overlay');
  const overlayResult = await analyzeApkBuffer(overlay.buffer, overlay.fileName, 'In-memory test');
  assert.equal(overlayResult.classification, 'MALICIOUS');
  assert.equal(overlayResult.technicalDetails.hasAccessibilityService, true);

  const calc = buildSyntheticSampleApk('benign-calculator');
  const calcResult = await analyzeApkBuffer(calc.buffer, calc.fileName, 'In-memory test');
  assert.equal(calcResult.classification, 'SAFE');
  assert.equal(calcResult.technicalDetails.packageName, 'com.example.ledgercalc');
});
