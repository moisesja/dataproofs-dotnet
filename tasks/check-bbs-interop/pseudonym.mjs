// bbs-2023 pseudonym cross-check (issue #74), with and without anonymous holder binding, on the BBS per-verifier
// linkability draft-05 profile.
//
// The second implementation is Grotto's pseudonym BBS (lib/PseudonymBBS.js) at the commit holder-binding.mjs pins,
// 98bcb8f195fe07ec3b46f26ce4d53df1e317a6fd. The bbs-2023 steps around it use the pinned
// @digitalbazaar/di-sd-primitives 3.3.0, and this script reads and writes the 0xd95d06/08 base and 0xd95d07/09 derived
// proof values (W3C CRD 2026-09-10 §3.2) itself.
//
//   node pseudonym.mjs [--repo <checkout>] [--grotto <dir containing lib/PseudonymBBS.js>] [--write-fixture <dir>]
//
// 1. .NET holder -> JavaScript verifier: HolderBindingPeer issues the W3C license credential to a fresh NetCrypto
//    holder for each feature and derives two reveals for the W3C verifierId; each must verify here, and fail with a
//    changed claim, with lengthBBSMessages one less, or with another nym_domain.
// 2. JavaScript holder -> .NET verifier: Grotto finalizes the pinned base this implementation issues from the W3C
//    inputs (with the published prover nym, prover blind and, for holder binding, holder secret) and derives a proof
//    inside the published W3C disclosure; its pseudonym must be the published one. HolderBindingPeer must verify it
//    with the expected context (and holder binding, where proven), and refuse it with a changed claim or another
//    expected context.
import assert from 'node:assert/strict';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import * as cborg from 'cborg';
import {
  createLabelMapFunction, hashCanonizedProof, hashMandatory, labelReplacementCanonicalizeJsonLd
} from '@digitalbazaar/di-sd-primitives';

const argument = name => {
  const index = process.argv.indexOf(name);
  // A missing value, or the next option where a value belongs, is refused before anything runs.
  if(index >= 0 && (process.argv[index + 1] === undefined || process.argv[index + 1].startsWith('--'))) {
    throw new Error(`${name} needs a value.`);
  }
  return index < 0 ? undefined : process.argv[index + 1];
};
// --repo runs this copy of the script against another checkout (the CI default is the checkout holding this file).
// Resolved once against this process's working directory, as holder-binding.mjs does, so a relative path names the
// same checkout for the files read here and for the .NET peer, which runs in that checkout.
const root = resolve(argument('--repo') ?? fileURLToPath(new URL('../../', import.meta.url)));
const writeFixture = argument('--write-fixture');
const grottoLib = argument('--grotto') ? join(argument('--grotto'), 'lib')
  : dirname(fileURLToPath(import.meta.resolve('@grottonetworking/bbs-signatures')));
const {API_ID_PSEUDONYM_BBS_SHA, bytesToHex, hexToBytes} = await import(pathToFileURL(join(grottoLib, 'BBS.js')));
const {ProofGenWithNym, ProofVerifyWithNym, VerifyFinalizeWithNym} =
  await import(pathToFileURL(join(grottoLib, 'PseudonymBBS.js')));
const api_id = API_ID_PSEUDONYM_BBS_SHA;
const te = new TextEncoder();

const vectors = join(root, 'tests/fixtures/w3c/vc-di-bbs/TestVectors');
const json = (...path) => JSON.parse(readFileSync(join(...path), 'utf8'));
const contexts = new Map([
  ['https://www.w3.org/2018/credentials/v1', join(root, 'tests/fixtures/contexts/credentials-v1.jsonld')],
  ['https://w3id.org/security/data-integrity/v2', join(root, 'tests/fixtures/contexts/data-integrity-v2.jsonld')],
  ['https://w3id.org/vdl/v1', join(root, 'tests/fixtures/w3c-ccg/vdl-vocab/vdl-v1.jsonld')],
  ['https://w3id.org/vdl/aamva/v1', join(root, 'tests/fixtures/w3c-ccg/vdl-vocab/vdl-aamva-v1.jsonld')]
]);
const documentLoader = async url => {
  assert(contexts.has(url), `Unexpected retrieval: ${url}`);
  return {contextUrl: null, documentUrl: url, document: json(contexts.get(url))};
};
const options = {documentLoader};

// Per feature: the W3C vector directory, the base and derived header bytes, the number of blind messages (the holder
// secret, always hidden) and the fixture name.
const FEATURES = {
  pseudonym: {dir: 'Pseudonym', base: 0x06, derived: 0x07, blind: 0, fixture: 'grotto-derived-reveal.json'},
  holderBindingPseudonym: {dir: 'PseudonymHB', base: 0x08, derived: 0x09, blind: 1, fixture: 'grotto-derived-reveal-hb.json'}
};
const featureOf = derivedHeader => Object.values(FEATURES).find(feature => feature.derived === derivedHeader);

const decodeProofValue = proofValue => {
  assert.equal(proofValue[0], 'u');
  const bytes = Buffer.from(proofValue.slice(1), 'base64url');
  assert.deepEqual([...bytes.subarray(0, 2)], [0xd9, 0x5d]);
  return {header: bytes[2], components: cborg.decode(bytes.subarray(3), {useMaps: true})};
};
const encodeProofValue = (header, components) =>
  'u' + Buffer.concat([Buffer.from([0xd9, 0x5d, header]), cborg.encode(components)]).toString('base64url');

// §3.2.1: bbsSignature, bbsHeader, publicKey, hmacKey, mandatoryPointers, signer_nym_entropy.
function parseBase(proofValue, header) {
  const decoded = decodeProofValue(proofValue);
  assert.equal(decoded.header, header);
  assert.equal(decoded.components.length, 6);
  const [bbsSignature, bbsHeader, publicKey, hmacKey, mandatoryPointers, signerNymEntropy] = decoded.components;
  return {bbsSignature, bbsHeader, publicKey, hmacKey, mandatoryPointers, signerNymEntropy};
}

// §3.2: bbsProof, compressed label map, mandatoryIndexes, selectiveIndexes, presentationHeader, nym_domain,
// pseudonym, lengthBBSMessages.
function parseDerived(proofValue) {
  const decoded = decodeProofValue(proofValue);
  const feature = featureOf(decoded.header);
  assert(feature, `not a pseudonym derived proof value: header 0x${decoded.header.toString(16)}`);
  assert.equal(decoded.components.length, 8);
  const [bbsProof, compressed, mandatoryIndexes, selectiveIndexes, presentationHeader, nymDomain, pseudonym,
    lengthBBSMessages] = decoded.components;
  const labelMap = new Map([...compressed].map(([key, value]) => [`c14n${key}`, `b${value}`]));
  return {feature, bbsProof, labelMap, mandatoryIndexes, selectiveIndexes, presentationHeader, nymDomain, pseudonym,
    lengthBBSMessages};
}

function serializeDerived({feature, bbsProof, labelMap, mandatoryIndexes, selectiveIndexes, presentationHeader, nymDomain,
  pseudonym, lengthBBSMessages}) {
  const compressed = new Map([...labelMap].map(([key, value]) =>
    [Number(key.slice('c14n'.length)), Number(value.slice(1))]));
  return encodeProofValue(feature.derived, [bbsProof, compressed, mandatoryIndexes, selectiveIndexes, presentationHeader,
    nymDomain, pseudonym, lengthBBSMessages]);
}

// VC Data Integrity createVerifyData, then draft-05 ProofVerifyWithNym with lengthBBSMessages as the issuer-known
// message count, one nym secret and the holder secret (holder binding only) as the last, hidden message.
async function verifyWithGrotto(document, publicKey, {lengthDelta = 0} = {}) {
  const {proof, ...unsecured} = document;
  const parsed = parseDerived(proof.proofValue);
  const proofHash = await hashCanonizedProof({document: unsecured, proof, options});
  const nquads = await labelReplacementCanonicalizeJsonLd({
    document: unsecured, labelMapFactoryFunction: createLabelMapFunction({labelMap: parsed.labelMap}), options
  });
  const mandatory = nquads.filter((_, index) => parsed.mandatoryIndexes.includes(index));
  const nonMandatory = nquads.filter((_, index) => !parsed.mandatoryIndexes.includes(index));
  const {mandatoryHash} = await hashMandatory({mandatory});
  // lengthDelta changes only the L given to the verifier, which moves the split between issuer and blind generators.
  const L = parsed.lengthBBSMessages + lengthDelta;
  const disclosures = Array(parsed.lengthBBSMessages + parsed.feature.blind).fill('HIDE');
  for(const index of parsed.selectiveIndexes) {
    disclosures[index] = 'DISCLOSE';
  }
  return ProofVerifyWithNym(publicKey, parsed.bbsProof, Buffer.concat([proofHash, mandatoryHash]),
    parsed.presentationHeader, parsed.pseudonym, parsed.nymDomain, 1, L,
    nonMandatory.map(nq => ['HASH', te.encode(nq)]), disclosures, api_id).catch(() => false);
}

const runPeer = (...peerArguments) => {
  const run = spawnSync('dotnet', ['run', '--project', 'tasks/check-bbs-interop/HolderBindingPeer', '--', ...peerArguments],
    {cwd: root, encoding: 'utf8'});
  assert.equal(run.status, 0, run.stdout + run.stderr);
  return run.stdout;
};
const peerLines = output => output.trim().split('\n').filter(line => line.startsWith('{')).map(line => JSON.parse(line));

const altered = document => {
  const copy = structuredClone(document);
  copy.issuer.name = 'Altered Department of Motor Vehicles';
  return copy;
};
const withNymDomain = (document, nymDomain) => {
  const copy = structuredClone(document);
  copy.proof.proofValue = serializeDerived({...parseDerived(document.proof.proofValue), nymDomain});
  return copy;
};

const verifierId = json(vectors, 'FeatureInputs', 'verifierInfo.json').verifierId;
const otherContext = 'https://other.verifier.example/';
assert.notEqual(verifierId, otherContext);
const context = te.encode(verifierId);

const scratch = mkdtempSync(join(tmpdir(), 'dataproofs-bbs-pseudonym-'));
try {
  // 1. .NET holder, JavaScript verifier.
  runPeer('pseudonym-issue-and-derive', root, scratch);
  const artifacts = json(scratch, 'dotnet-pseudonym-reveals.json');
  const publicKey = hexToBytes(artifacts.publicKeyHex);
  assert.deepEqual(artifacts.reveals.map(({feature, kind}) => `${feature}/${kind}`), [
    'pseudonym/selective', 'pseudonym/mandatory-only',
    'holderBindingPseudonym/selective', 'holderBindingPseudonym/mandatory-only']);
  const dotnetPseudonyms = new Map();
  for(const {feature, kind, document} of artifacts.reveals) {
    const label = `.NET ${feature} ${kind} reveal`;
    const parsed = parseDerived(document.proof.proofValue);
    assert.equal(parsed.feature, FEATURES[feature], `${label}: header`);
    assert.deepEqual(parsed.nymDomain, context, `${label}: nym_domain is the verifierId`);
    assert.equal(await verifyWithGrotto(document, publicKey), true, `${label} must verify`);
    assert.equal(await verifyWithGrotto(altered(document), publicKey), false, `${label}: a changed claim must fail`);
    assert.equal(await verifyWithGrotto(document, publicKey, {lengthDelta: -1}), false,
      `${label}: lengthBBSMessages one less must fail`);
    assert.equal(await verifyWithGrotto(withNymDomain(document, context), publicKey), true,
      `${label}: re-encoding the proof value alone must not fail`);
    assert.equal(await verifyWithGrotto(withNymDomain(document, te.encode(otherContext)), publicKey), false,
      `${label}: another nym_domain must fail`);
    // One holder and one context give one pseudonym across its presentations.
    const pseudonym = bytesToHex(parsed.pseudonym);
    assert.equal(dotnetPseudonyms.get(feature) ?? pseudonym, pseudonym, `${label}: pseudonym differs between reveals`);
    dotnetPseudonyms.set(feature, pseudonym);
  }

  // 2. JavaScript holder, .NET verifier: the published W3C disclosure with a draft-05 proof from Grotto, from the
  //    base this implementation issues from the W3C inputs.
  const keys = json(vectors, 'BBSKeyMaterial.json');
  const issuerKey = hexToBytes(keys.publicKeyHex);
  const bases = json(root, 'tests/fixtures/generated/bbs-2023-pseudonym/w3c-input-bases.json');
  const proverNym = BigInt('0x' + json(vectors, 'FeatureInputs', 'proverNym.json').proverNymHex);
  const holderSecret = hexToBytes(json(vectors, 'FeatureInputs', 'holderSecret.json').holderSecretHex);
  const signerNymEntropyHex = json(vectors, 'FeatureInputs', 'signerNymEntropy.json').signerNymEntropyHex;
  const {proofValue: _, ...baseOptions} = json(vectors, 'Pseudonym', 'addSignedSDBase.json').proof;
  const grottoReveals = {};
  for(const [name, feature] of Object.entries(FEATURES)) {
    const label = `Grotto ${name} reveal`;
    const base = parseBase(bases[name], feature.base);
    assert.equal(bytesToHex(base.publicKey), keys.publicKeyHex, `${name} base: public key`);
    assert.equal(bytesToHex(base.signerNymEntropy), signerNymEntropyHex, `${name} base: signer_nym_entropy`);
    const messages = json(vectors, feature.dir, 'addBaseTransform.json').nonMandatory.value
      .map(([, nq]) => ['HASH', te.encode(nq)]);
    const blindMessages = feature.blind ? [['HASH', holderSecret]] : [];
    const proverBlind = BigInt('0x' + json(vectors, feature.dir, 'commitmentInfo.json').secretProverBlind);
    // Throws unless the pinned base signature verifies with the published holder state.
    const nymSecrets = await VerifyFinalizeWithNym(issuerKey, base.bbsSignature, base.bbsHeader, messages, blindMessages,
      [proverNym], BigInt('0x' + signerNymEntropyHex), proverBlind, api_id);
    assert.equal(nymSecrets[0], BigInt('0x' + json(vectors, feature.dir, 'nymSecret.json').nymSecretHex),
      `${name}: Grotto's nym secret must equal the published one`);

    const disclosure = json(vectors, feature.dir, 'derivedDisclosureData.json');
    const presentationHeader = Uint8Array.from(Object.values(disclosure.presentationHeader));
    assert.equal(bytesToHex(presentationHeader), '113377aa');
    assert.equal(disclosure.lengthBBSMessages, messages.length);
    const [bbsProof, pseudonymPoint] = await ProofGenWithNym(issuerKey, base.bbsSignature, base.bbsHeader,
      presentationHeader, nymSecrets, context, messages, blindMessages,
      messages.map((_, index) => disclosure.adjSelectiveIndexes.includes(index) ? 'DISCLOSE' : 'HIDE'),
      blindMessages.map(() => 'HIDE'), proverBlind, api_id);
    const pseudonym = pseudonymPoint.toBytes(true);
    assert.equal(bytesToHex(pseudonym), disclosure.pseudonym, `${label}: pseudonym must equal the W3C published one`);

    const {proof: __, ...body} = json(vectors, feature.dir, 'derivedRevealDocument.json');
    const reveal = {...body, proof: {...baseOptions, proofValue: serializeDerived({
      feature, bbsProof, labelMap: new Map(disclosure.labelMap.value), mandatoryIndexes: disclosure.mandatoryIndexes,
      selectiveIndexes: disclosure.adjSelectiveIndexes, presentationHeader, nymDomain: context, pseudonym,
      lengthBBSMessages: messages.length
    })}};
    assert.equal(await verifyWithGrotto(reveal, issuerKey), true, `${label}: Grotto must verify its own reveal`);
    grottoReveals[name] = reveal;

    writeFileSync(join(scratch, `${name}.json`), JSON.stringify(reveal));
    writeFileSync(join(scratch, `${name}-altered.json`), JSON.stringify(altered(reveal)));
    const requireHolderBinding = String(feature.blind === 1);
    const expected = peerLines(runPeer('pseudonym-verify', root, verifierId, requireHolderBinding,
      join(scratch, `${name}.json`), join(scratch, `${name}-altered.json`)));
    const other = peerLines(runPeer('pseudonym-verify', root, otherContext, requireHolderBinding,
      join(scratch, `${name}.json`)));
    const results = [...expected, ...other];
    assert.deepEqual(
      results.map(({verified, holderBindingProven, pseudonymHex, pseudonymContext, reason}) =>
        ({verified, holderBindingProven, pseudonymHex, pseudonymContext, reason})),
      [{verified: true, holderBindingProven: feature.blind === 1, pseudonymHex: disclosure.pseudonym,
        pseudonymContext: verifierId, reason: null},
      {verified: false, holderBindingProven: false, pseudonymHex: null, pseudonymContext: null,
        reason: 'CRYPTOGRAPHIC_VERIFICATION_FAILED'},
      {verified: false, holderBindingProven: false, pseudonymHex: null, pseudonymContext: null,
        reason: 'PSEUDONYM_CONTEXT_MISMATCH'}],
      `${label}: .NET verification results ${JSON.stringify(results)}`);
  }

  if(writeFixture) {
    for(const [name, feature] of Object.entries(FEATURES)) {
      writeFileSync(join(writeFixture, feature.fixture), JSON.stringify(grottoReveals[name], null, 2) + '\n');
    }
  }

  console.log('bbs-2023 pseudonyms: 4 .NET reveals (pseudonym and holder-binding pseudonym, selective and ' +
    'mandatory-only) verify with Grotto pseudonym BBS (draft-05), and a changed claim, lengthBBSMessages or nym_domain ' +
    'fails; 2 Grotto draft-05 reveals carry the W3C published pseudonym and verify in .NET for the expected context ' +
    '(with holder binding required for the holder-binding pseudonym), and a changed claim or another expected context ' +
    'fails.');
} finally {
  rmSync(scratch, {recursive: true, force: true});
}
