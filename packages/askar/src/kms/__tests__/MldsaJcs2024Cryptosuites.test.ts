import { readFileSync } from 'node:fs'
import path from 'node:path'
import { DidsApi, InjectionSymbols, Kms, MultiBaseEncoder, TypedArrayEncoder } from '@credo-ts/core'
import { NativeAskar } from '@openwallet-foundation/askar-nodejs'
import { PublicJwk } from '../../../../core/src/modules/kms'
import { Mldsa44Jcs2024Cryptosuite } from '../../../../core/src/modules/w3c-di/cryptosuites/mldsa44-jcs-2024/Mldsa44Jcs2024Cryptosuite'
import { Mldsa65Jcs2024Cryptosuite } from '../../../../core/src/modules/w3c-di/cryptosuites/mldsa65-jcs-2024/Mldsa65Jcs2024Cryptosuite'
import { getAgentConfig, getAgentContext, getAskarStoreConfig } from '../../../../core/tests'
import { NodeFileSystem } from '../../../../node/src/NodeFileSystem'
import { AskarModuleConfig } from '../../AskarModuleConfig'
import { AskarStoreManager } from '../../AskarStoreManager'
import { AskarKeyManagementService } from '../AskarKeyManagementService'

const specVectors = [
  {
    algorithm: 'ML-DSA-44',
    cryptosuite: 'mldsa44-jcs-2024',
    hashName: 'sha-256',
    hashDataHex:
      '76bf46e6029d83c67fac596744bc04e6ad43c157b8c5d23418cfd8f0cb74df296ca388adaff807c71d063f666548493ba60c8c0fa109b3dd1e2564d61abe09cc',
    keySuffix: '44',
    signatureLength: 2420,
    signedCredentialFile: 'signed-mldsa44-jcs-2024.json',
    suiteClass: Mldsa44Jcs2024Cryptosuite,
  },
  {
    algorithm: 'ML-DSA-65',
    cryptosuite: 'mldsa65-jcs-2024',
    hashName: 'sha-384',
    hashDataHex:
      'dfef4db0d535feea7950b3f92235f822c2ea4dd83df52692fd27f608a4f3ddf9c18ed692795e687a2e8361dbd37228ccaa62b18bff16f29dc9a0b807f7ba036f503e685b2e7d9b64788a0ce7c54b0572e0a44795f9a6c2bc390f4933a60f6165',
    keySuffix: '65',
    signatureLength: 3309,
    signedCredentialFile: 'signed-mldsa65-jcs-2024.json',
    suiteClass: Mldsa65Jcs2024Cryptosuite,
  },
] as const

type SignedCredential = {
  '@context': string[]
  proof: {
    type: 'DataIntegrityProof'
    cryptosuite: string
    verificationMethod: string
    proofValue: string
    [key: string]: unknown
  }
  [key: string]: unknown
}

function readSignedCredential(filename: string): SignedCredential {
  return JSON.parse(readFileSync(path.join(__dirname, '../__fixtures__', filename), 'utf-8')) as SignedCredential
}

describe.each(specVectors)('$cryptosuite with Askar', (parameters) => {
  const signedCredential = readSignedCredential(parameters.signedCredentialFile)
  const proof = signedCredential.proof
  const verificationMethod = proof.verificationMethod
  const publicJwk = PublicJwk.fromFingerprint(verificationMethod.slice('did:key:'.length))
  let agentContext: ReturnType<typeof getAgentContext>
  let didsApi: {
    resolveDidDocument: ReturnType<typeof vi.fn>
    getCreatedDids: ReturnType<typeof vi.fn>
  }

  beforeAll(() => {
    didsApi = {
      resolveDidDocument: vi.fn().mockResolvedValue({
        id: verificationMethod,
        getVerificationMethod: vi.fn().mockReturnValue({
          id: verificationMethod,
          type: 'JsonWebKey2020',
          controller: verificationMethod,
          publicKeyJwk: publicJwk.toJson(),
        }),
      }),
      getCreatedDids: vi.fn(),
    }
    agentContext = getAgentContext({
      agentConfig: getAgentConfig(`Mldsa${parameters.keySuffix}Jcs2024AskarTest`),
      registerInstances: [
        [InjectionSymbols.FileSystem, new NodeFileSystem()],
        [
          AskarModuleConfig,
          new AskarModuleConfig({
            askar: NativeAskar,
            store: getAskarStoreConfig(`Mldsa${parameters.keySuffix}Jcs2024AskarTest`),
          }),
        ],
        [DidsApi, didsApi],
      ],
      kmsBackends: [new AskarKeyManagementService()],
    })
  })

  afterAll(async () => {
    if (agentContext) await agentContext.dependencyManager.resolve(AskarStoreManager).deleteStore(agentContext)
  })

  test('hashes the signed credential to the W3C test vector output', () => {
    const cryptosuite = new parameters.suiteClass(agentContext)
    const { proof: _proof, ...unsecuredDocument } = signedCredential
    const { proofValue: _proofValue, ...proofOptions } = proof
    const transformedDocument = cryptosuite.transformation(unsecuredDocument, proofOptions as never)
    const canonicalProofConfig = cryptosuite.proofConfiguration(proofOptions as never)
    const hashData = cryptosuite.hashing(transformedDocument, canonicalProofConfig, publicJwk)

    expect(TypedArrayEncoder.toHex(hashData)).toBe(parameters.hashDataHex)
    expect(hashData).toHaveLength(parameters.hashName === 'sha-256' ? 64 : 96)
  })

  test('verifies the W3C signed credential test vector', async () => {
    const cryptosuite = new parameters.suiteClass(agentContext)
    const { proof: credentialProof, ...unsecuredDocument } = signedCredential
    const { proofValue, ...proofOptions } = credentialProof
    const result = await cryptosuite.verifyProof({
      unsecuredDocument,
      proof: { ...proofOptions, proofValue } as never,
    })

    expect(result.verified).toBe(true)
    expect(result.verifiedDocument).toEqual(unsecuredDocument)
    expect(MultiBaseEncoder.decode(proofValue).data).toHaveLength(parameters.signatureLength)
  })

  test('creates and verifies a proof using the real Askar backend', async () => {
    const keyManagementApi = agentContext.dependencyManager.resolve(Kms.KeyManagementApi)
    const { keyId, publicJwk: createdPublicJwk } = await keyManagementApi.createKeyForSignatureAlgorithm({
      algorithm: parameters.algorithm,
    })
    const verificationMethodForCreatedKey = `did:example:issuer#key-${parameters.keySuffix}`

    didsApi.resolveDidDocument.mockResolvedValue({
      id: 'did:example:issuer',
      getVerificationMethod: vi.fn().mockReturnValue({
        id: verificationMethodForCreatedKey,
        type: 'JsonWebKey2020',
        controller: 'did:example:issuer',
        publicKeyJwk: createdPublicJwk,
      }),
    })
    didsApi.getCreatedDids.mockResolvedValue([
      { keys: [{ didDocumentRelativeKeyId: `#key-${parameters.keySuffix}`, kmsKeyId: keyId }] },
    ])

    const cryptosuite = new parameters.suiteClass(agentContext)
    const document = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      id: `urn:example:credential:${parameters.keySuffix}`,
      type: ['VerifiableCredential'],
      issuer: 'did:example:issuer',
      credentialSubject: { id: 'did:example:subject', name: 'Ada Lovelace' },
    }
    const createdProof = await cryptosuite.createProof(document, {
      type: 'DataIntegrityProof',
      cryptosuite: parameters.cryptosuite,
      created: '2025-01-01T00:00:00Z',
      proofPurpose: 'assertionMethod',
      verificationMethod: verificationMethodForCreatedKey,
    })

    expect(MultiBaseEncoder.decode(createdProof.proofValue).data).toHaveLength(parameters.signatureLength)
    await expect(cryptosuite.verifyProof({ unsecuredDocument: document, proof: createdProof })).resolves.toEqual({
      verified: true,
      verifiedDocument: document,
    })
    await expect(
      cryptosuite.verifyProof({
        unsecuredDocument: { ...document, credentialSubject: { id: 'did:example:subject', name: 'Grace Hopper' } },
        proof: createdProof,
      })
    ).resolves.toEqual({ verified: false, verifiedDocument: null })
  })
})
