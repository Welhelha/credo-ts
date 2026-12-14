import { getAgentConfig, getAgentContext } from '../../../../tests/helpers'
import type { AgentContext } from '../../../agent/context'
import { Hasher } from '../../../crypto'
import { MultiBaseEncoder, TypedArrayEncoder } from '../../../utils'
import { DidsApi } from '../../dids'
import { KeyManagementApi, PublicJwk } from '../../kms'
import { Mldsa44Jcs2024Cryptosuite } from '../cryptosuites/mldsa44-jcs-2024/Mldsa44Jcs2024Cryptosuite'
import { Mldsa65Jcs2024Cryptosuite } from '../cryptosuites/mldsa65-jcs-2024/Mldsa65Jcs2024Cryptosuite'
import type { W3cDataIntegrityCryptosuiteProofOptions } from '../W3cDataIntegrityProof'

const verificationMethod = 'did:key:z6Mkexample#z6Mkexample'

const cryptosuiteParameters = [
  {
    algorithm: 'ML-DSA-44',
    cryptosuite: 'mldsa44-jcs-2024',
    hashName: 'sha-256',
    hashLength: 32,
    publicKeyLength: 1312,
    signatureLength: 2420,
    suiteClass: Mldsa44Jcs2024Cryptosuite,
    otherAlgorithm: 'ML-DSA-65',
    otherPublicKeyLength: 1952,
  },
  {
    algorithm: 'ML-DSA-65',
    cryptosuite: 'mldsa65-jcs-2024',
    hashName: 'sha-384',
    hashLength: 48,
    publicKeyLength: 1952,
    signatureLength: 3309,
    suiteClass: Mldsa65Jcs2024Cryptosuite,
    otherAlgorithm: 'ML-DSA-44',
    otherPublicKeyLength: 1312,
  },
] as const

describe.each(cryptosuiteParameters)('$cryptosuite', (parameters) => {
  let agentContext: AgentContext
  let cryptosuite: Mldsa44Jcs2024Cryptosuite | Mldsa65Jcs2024Cryptosuite
  let publicJwk: { kty: 'AKP'; alg: 'ML-DSA-44' | 'ML-DSA-65'; pub: string }
  let proofOptions: W3cDataIntegrityCryptosuiteProofOptions
  let keyManagementApi: { sign: ReturnType<typeof vi.fn>; verify: ReturnType<typeof vi.fn> }

  beforeEach(() => {
    publicJwk = {
      kty: 'AKP',
      alg: parameters.algorithm,
      pub: TypedArrayEncoder.toBase64Url(new Uint8Array(parameters.publicKeyLength).fill(1)),
    }
    proofOptions = {
      type: 'DataIntegrityProof',
      cryptosuite: parameters.cryptosuite,
      proofPurpose: 'assertionMethod',
      verificationMethod,
    }

    const didsApi = {
      resolveDidDocument: vi.fn().mockResolvedValue({
        id: 'did:key:z6Mkexample',
        getVerificationMethod: vi.fn().mockReturnValue({
          id: verificationMethod,
          type: 'JsonWebKey2020',
          controller: 'did:key:z6Mkexample',
          publicKeyJwk: publicJwk,
        }),
      }),
      getCreatedDids: vi
        .fn()
        .mockResolvedValue([{ keys: [{ didDocumentRelativeKeyId: '#z6Mkexample', kmsKeyId: 'mldsa-key' }] }]),
    }
    keyManagementApi = {
      sign: vi.fn().mockResolvedValue({ signature: new Uint8Array(parameters.signatureLength).fill(7) }),
      verify: vi.fn().mockResolvedValue({ verified: true }),
    }
    agentContext = getAgentContext({
      agentConfig: getAgentConfig(`${parameters.cryptosuite}Test`),
      registerInstances: [
        [DidsApi, didsApi],
        [KeyManagementApi, keyManagementApi],
      ],
    })
    cryptosuite = new parameters.suiteClass(agentContext)
    ;(cryptosuite as unknown as { keyManagementApi: KeyManagementApi }).keyManagementApi =
      keyManagementApi as unknown as KeyManagementApi
  })

  test(`canonicalizes documents and hashes proof configuration before document data with ${parameters.hashName}`, () => {
    const document = cryptosuite.transformation({ b: 2, a: 1 }, proofOptions)
    const proofConfig = cryptosuite.proofConfiguration(proofOptions)
    expect(document).toBe('{"a":1,"b":2}')
    const expectedHashData = new Uint8Array(parameters.hashLength * 2)
    expectedHashData.set(Hasher.hash(TypedArrayEncoder.fromUtf8String(proofConfig), parameters.hashName), 0)
    expectedHashData.set(
      Hasher.hash(TypedArrayEncoder.fromUtf8String(document), parameters.hashName),
      parameters.hashLength
    )
    expect(cryptosuite.hashing(document, proofConfig, PublicJwk.fromPublicJwk(publicJwk))).toEqual(expectedHashData)
  })

  test('uses shared timestamp validation', () => {
    expect(() => cryptosuite.proofConfiguration({ ...proofOptions, created: '2026-11-17T00:00:00' })).toThrow(
      'Proof created must be a valid dateTimeStamp'
    )
  })

  test(`creates and verifies a ${parameters.signatureLength}-byte signature`, async () => {
    const document = { id: 'urn:example:1', value: 'signed' }
    const proof = await cryptosuite.createProof(document, proofOptions)
    const decodedProof = MultiBaseEncoder.decode(proof.proofValue)

    expect(decodedProof.baseName).toBe('base64url')
    expect(decodedProof.data).toHaveLength(parameters.signatureLength)
    expect(keyManagementApi.sign).toHaveBeenCalledWith(
      expect.objectContaining({ algorithm: parameters.algorithm, keyId: 'mldsa-key' })
    )

    const result = await cryptosuite.verifyProof({ unsecuredDocument: document, proof })
    expect(result).toEqual({ verified: true, verifiedDocument: document })
    expect(keyManagementApi.verify).toHaveBeenCalledWith(
      expect.objectContaining({ algorithm: parameters.algorithm, signature: decodedProof.data })
    )
  })

  test('verifies structurally equivalent inline contexts and preserves repeated object references', async () => {
    const context = { name: 'https://example.org/name' }
    const shared = { value: 'shared' }
    const document = {
      '@context': ['https://www.w3.org/ns/credentials/v2', context],
      id: 'urn:example:1',
      first: shared,
      second: shared,
    }
    const proof = await cryptosuite.createProof(document, proofOptions)
    const parsedDocument = JSON.parse(JSON.stringify(document))

    await expect(cryptosuite.verifyProof({ unsecuredDocument: parsedDocument, proof })).resolves.toMatchObject({
      verified: true,
    })
  })

  test('rejects signatures with an invalid encoding or length without calling verification', async () => {
    const document = { id: 'urn:example:1' }
    const invalidProofs = [
      { ...proofOptions, proofValue: MultiBaseEncoder.encode(new Uint8Array([32]), 'base58btc') },
      {
        ...proofOptions,
        proofValue: MultiBaseEncoder.encode(new Uint8Array(parameters.signatureLength - 1), 'base64url'),
      },
    ]

    for (const proof of invalidProofs) {
      const result = await cryptosuite.verifyProof({ unsecuredDocument: document, proof })
      expect(result).toEqual({ verified: false, verifiedDocument: null })
    }

    expect(keyManagementApi.verify).not.toHaveBeenCalled()
  })

  test(`rejects ${parameters.otherAlgorithm} keys`, async () => {
    const didsApi = agentContext.dependencyManager.resolve(DidsApi)
    vi.spyOn(didsApi, 'resolveDidDocument').mockResolvedValue({
      id: 'did:key:z6Mkexample',
      getVerificationMethod: vi.fn().mockReturnValue({
        id: verificationMethod,
        type: 'JsonWebKey2020',
        controller: 'did:key:z6Mkexample',
        publicKeyJwk: {
          ...publicJwk,
          alg: parameters.otherAlgorithm,
          pub: TypedArrayEncoder.toBase64Url(new Uint8Array(parameters.otherPublicKeyLength).fill(1)),
        },
      }),
    } as never)

    await expect(cryptosuite.createProof({ id: 'urn:example:1' }, proofOptions)).rejects.toThrow(
      `only supports ${parameters.algorithm} keys`
    )
    expect(keyManagementApi.sign).not.toHaveBeenCalled()
  })
})
