import * as webhookVerify from '@stephenspage/webhook-verify';
import type {
  BodySignatureOptions,
  HmacAlgorithm,
  SignatureEncoding,
  TimestampedVerifyOptions,
} from '@stephenspage/webhook-verify';

const body = '{}';
const secret = 'fixture-secret';
const algorithm: HmacAlgorithm = 'sha256';
const encoding: SignatureEncoding = 'hex';
const bodyOptions: BodySignatureOptions = { algorithm, encoding };
const timestamp = 1_700_000_000;
const timestampedOptions: TimestampedVerifyOptions = { nowSeconds: timestamp };
const url = 'https://example.test/webhook';

const bodySignature = webhookVerify.signBody(body, secret, bodyOptions);
webhookVerify.safeEqual(bodySignature, bodySignature);
webhookVerify.verifyBody(body, bodySignature, secret, bodyOptions);
webhookVerify.verifyGitHub(body, `sha256=${bodySignature}`, secret);

const timestampedSignature = webhookVerify.signTimestamped(body, secret, timestamp);
webhookVerify.verifyTimestamped(body, timestampedSignature, secret, timestampedOptions);
webhookVerify.verifyStripe(body, timestampedSignature, secret, timestampedOptions);
webhookVerify.constructStripeEvent(body, timestampedSignature, secret, timestampedOptions);

webhookVerify.verifyTwilio(url, {}, null, secret);
webhookVerify.verifyMandrill(url, {}, null, secret);
new webhookVerify.WebhookSignatureError('fixture');

console.log('Installed package exports verified');
