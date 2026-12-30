import test from 'node:test';
import assert from 'node:assert/strict';
import { CertificateInputError, checkCertificateImage, listDetails, readIssuer } from '../lib/certificate-file.js';

test('accepts an issuer with a link to its own website', () => {
  assert.deepEqual(
    readIssuer({ issuer: ' Example Lab ', issuerUrl: 'https://lab.example/check?no=1' }, ['shop.example']),
    { issuer: 'Example Lab', issuerUrl: 'https://lab.example/check?no=1' }
  );
});

test('rejects a missing issuer, a bad link, or a link back to this website', () => {
  const invalid = [
    { issuer: '', issuerUrl: 'https://lab.example' },
    { issuer: 'Lab', issuerUrl: '' },
    { issuer: 'Lab', issuerUrl: 'lab.example' },
    { issuer: 'Lab', issuerUrl: 'javascript:alert(1)' },
    { issuer: 'Lab', issuerUrl: 'https://www.shop.example/report/1' }
  ];
  invalid.forEach((fields) => {
    assert.throws(() => readIssuer(fields, ['shop.example']), CertificateInputError, JSON.stringify(fields));
  });
});

test('accepts only PNG, JPEG and WebP certificate images', () => {
  checkCertificateImage({ mimetype: 'image/png' });
  assert.throws(() => checkCertificateImage({ mimetype: 'image/svg+xml' }), CertificateInputError);
  assert.throws(() => checkCertificateImage({ mimetype: 'application/pdf' }), CertificateInputError);
});

test('lists filled details in order and skips blanks and the ***** placeholder', () => {
  const details = listDetails({ density: '3.33g/cm³', result: '翡翠', mass: ' 50g ', optical: ' ', remarks: '*****', issuer: 'Lab' });
  assert.deepEqual(details.map(({ label, value }) => [label, value]), [
    ['Result', '翡翠'], ['Total mass', '50g'], ['Density', '3.33g/cm³']
  ]);
});
