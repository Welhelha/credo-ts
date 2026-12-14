import { type PublicJwk } from '../../../kms'
import { MlDsa65PublicJwk } from '../../../kms/jwk/kty/akp/MlDsa65PublicJwk'
import { JcsCryptosuite, type JcsCryptosuiteKeyParameters } from '../JcsCryptosuite'

// ML-DSA-65 is security category 3, for which the specification selects SHA-384.
const ML_DSA_65_PARAMETERS: JcsCryptosuiteKeyParameters = {
  hashName: 'sha-384',
  signatureAlgorithm: 'ML-DSA-65',
  signatureLength: 3309,
}

export class Mldsa65Jcs2024Cryptosuite extends JcsCryptosuite {
  public readonly cryptosuite = 'mldsa65-jcs-2024'
  protected readonly supportedKeys = 'ML-DSA-65'
  protected readonly proofValueMultibase = 'base64url'

  protected getKeyParameters(publicJwk: PublicJwk) {
    return publicJwk.is(MlDsa65PublicJwk) ? ML_DSA_65_PARAMETERS : undefined
  }
}
