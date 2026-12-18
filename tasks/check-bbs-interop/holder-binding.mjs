// bbs-2023 anonymous holder binding cross-check (issue #73), on the Blind BBS draft-05 profile.
//
// The second implementation is Grotto's Blind BBS (lib/BlindBBS.js) pinned to commit
// 98bcb8f195fe07ec3b46f26ce4d53df1e317a6fd, the last commit to change lib/BlindBBS.js before its move to the
// Sigma-proof drafts; its commitment, generator and signature fixtures equal draft-05 §10.1.1-10.1.4 (README.md). The bbs-2023 steps around it use the pinned
// @digitalbazaar/di-sd-primitives 3.3.0, and this script reads and writes the 0xd95d05 proof value itself.
//
//   node holder-binding.mjs [--repo <checkout>] [--grotto <dir containing lib/BlindBBS.js>] [--write-fixture <path>]
//
// 1. .NET holder -> JavaScript verifier: HolderBindingPeer issues the W3C license credential to a fresh NetCrypto
//    holder and derives two reveals; each must verify here, and fail with a changed claim or lengthBBSMessages.
// 2. JavaScript holder -> .NET verifier: Grotto derives a draft-05 proof from the published W3C HolderBinding base with
//    the published holder secret and prover blind, inside the published W3C disclosure; HolderBindingPeer must verify
//    it, with holder binding required, and refuse it with a changed claim.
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
// Resolved once against this process's working directory, so a relative path names the same checkout for the files read
// here and for the .NET peer, which runs in that checkout (PR #104 review 6404327216).
const root = resolve(argument('--repo') ?? fileURLToPath(new URL('../../', import.meta.url)));
const writeFixture = argument('--write-fixture');
const grottoLib = argument('--grotto') ? join(argument('--grotto'), 'lib')
  : dirname(fileURLToPath(import.meta.resolve('@grottonetworking/bbs-signatures')));
const {API_ID_BLIND_BBS_SHA, bytesToHex, hexToBytes} = await import(pathToFileURL(join(grottoLib, 'BBS.js')));
const {BlindProofGen, BlindProofVerify, BlindVerify} = await import(pathToFileURL(join(grottoLib, 'BlindBBS.js')));
const api_id = API_ID_BLIND_BBS_SHA;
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
const HEADER = [0xd9, 0x5d, 0x05];

function parseDerived(proofValue) {
  const bytes = Buffer.from(proofValue.slice(1), 'base64url');
  assert.deepEqual([...bytes.subarray(0, 3)], HEADER);
  const components = cborg.decode(bytes.subarray(3), {useMaps: true});
  assert.equal(components.length, 6);
  const [bbsProof, compressed, mandatoryIndexes, selectiveIndexes, presentationHeader, lengthBBSMessages] = components;
  const labelMap = new Map([...compressed].map(([key, value]) => [`c14n${key}`, `b${value}`]));
  return {bbsProof, labelMap, mandatoryIndexes, selectiveIndexes, presentationHeader, lengthBBSMessages};
}

function serializeDerived({bbsProof, labelMap, mandatoryIndexes, selectiveIndexes, presentationHeader, lengthBBSMessages}) {
  const compressed = new Map([...labelMap].map(([key, value]) =>
    [Number(key.slice('c14n'.length)), Number(value.slice(1))]));
  const body = cborg.encode([bbsProof, compressed, mandatoryIndexes, selectiveIndexes, presentationHeader, lengthBBSMessages]);
  return 'u' + Buffer.concat([Buffer.from(HEADER), body]).toString('base64url');
}

// VC Data Integrity createVerifyData, then Blind BBS draft-05 ProofVerify with lengthBBSMessages as L (§3.3.5 step 6.2).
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
  const disclosures = Array(parsed.lengthBBSMessages + 1).fill('HIDE');
  for(const index of parsed.selectiveIndexes) {
    disclosures[index] = 'DISCLOSE';
  }
  return BlindProofVerify(publicKey, parsed.bbsProof, Buffer.concat([proofHash, mandatoryHash]),
    parsed.presentationHeader, L, nonMandatory.map(nq => ['HASH', te.encode(nq)]), disclosures, api_id)
    .catch(() => false);
}

const runPeer = (...peerArguments) => {
  const run = spawnSync('dotnet', ['run', '--project', 'tasks/check-bbs-interop/HolderBindingPeer', '--', ...peerArguments],
    {cwd: root, encoding: 'utf8'});
  assert.equal(run.status, 0, run.stdout + run.stderr);
  return run.stdout;
};

const altered = document => {
  const copy = structuredClone(document);
  copy.issuer.name = 'Altered Department of Motor Vehicles';
  return copy;
};

const scratch = mkdtempSync(join(tmpdir(), 'dataproofs-bbs-holder-binding-'));
try {
  // 1. .NET holder, JavaScript verifier.
  runPeer('issue-and-derive', root, scratch);
  const artifacts = json(scratch, 'dotnet-reveals.json');
  const publicKey = hexToBytes(artifacts.publicKeyHex);
  assert.equal(artifacts.reveals.length, 2);
  for(const reveal of artifacts.reveals) {
    assert.equal(await verifyWithGrotto(reveal, publicKey), true, 'a .NET holder-binding reveal must verify');
    assert.equal(await verifyWithGrotto(altered(reveal), publicKey), false, 'a changed claim must fail');
    assert.equal(await verifyWithGrotto(reveal, publicKey, {lengthDelta: -1}), false, 'a wrong L must fail');
  }

  // 2. JavaScript holder, .NET verifier: the published W3C disclosure with a draft-05 proof from Grotto.
  const keys = json(vectors, 'BBSKeyMaterial.json');
  const issuerKey = hexToBytes(keys.publicKeyHex);
  const signature = json(vectors, 'HolderBinding', 'addRawBaseSignatureInfo.json');
  const header = hexToBytes(signature.bbsHeader);
  const messages = json(vectors, 'HolderBinding', 'addBaseTransform.json').nonMandatory.value
    .map(([, nq]) => ['HASH', te.encode(nq)]);
  const holder = [['HASH', hexToBytes(json(vectors, 'FeatureInputs', 'holderSecret.json').holderSecretHex)]];
  const proverBlind = BigInt('0x' + json(vectors, 'HolderBinding', 'commitmentInfo.json').secretProverBlind);
  assert.equal(await BlindVerify(issuerKey, hexToBytes(signature.bbsSignature), header, messages, holder, proverBlind, api_id), true,
    'Grotto must verify the published blind signature with the published holder state');

  const published = json(vectors, 'HolderBinding', 'derivedRevealDocument.json');
  const disclosure = parseDerived(published.proof.proofValue);
  const issuerDisclosures = Array(messages.length).fill('HIDE');
  for(const index of disclosure.selectiveIndexes) {
    issuerDisclosures[index] = 'DISCLOSE';
  }
  const [bbsProof] = await BlindProofGen(issuerKey, hexToBytes(signature.bbsSignature), header,
    disclosure.presentationHeader, messages, holder, issuerDisclosures, ['HIDE'], proverBlind, api_id);
  const grottoReveal = structuredClone(published);
  grottoReveal.proof.proofValue = serializeDerived({...disclosure, bbsProof});
  assert.equal(await verifyWithGrotto(grottoReveal, issuerKey), true, 'Grotto must verify its own reveal');

  writeFileSync(join(scratch, 'grotto-reveal.json'), JSON.stringify(grottoReveal));
  writeFileSync(join(scratch, 'grotto-reveal-altered.json'), JSON.stringify(altered(grottoReveal)));
  const lines = runPeer('verify', root, join(scratch, 'grotto-reveal.json'), join(scratch, 'grotto-reveal-altered.json'))
    .trim().split('\n').filter(line => line.startsWith('{')).map(line => JSON.parse(line));
  assert.deepEqual(lines.map(({verified, holderBindingProven}) => ({verified, holderBindingProven})),
    [{verified: true, holderBindingProven: true}, {verified: false, holderBindingProven: false}]);

  if(writeFixture) {
    writeFileSync(writeFixture, JSON.stringify(grottoReveal, null, 2) + '\n');
  }

  console.log('bbs-2023 holder binding: 2 .NET reveals verify with Grotto Blind BBS (draft-05) and a changed claim or ' +
    'lengthBBSMessages fails; a Grotto draft-05 reveal verifies in .NET with holder binding required, and a changed ' +
    `claim fails. Grotto proof: ${bytesToHex(bbsProof).slice(0, 16)}…`);
} finally {
  rmSync(scratch, {recursive: true, force: true});
}
