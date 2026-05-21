const express = require('express');
const AWS = require('aws-sdk');
const { v4: uuidv4 } = require('uuid');
const winston = require('winston');
const helmet = require('helmet');
const cors = require('cors');

const logger = winston.createLogger({
  level: 'info',
  format: winston.format.json(),
  transports: [new winston.transports.Console()]
});

const iam = new AWS.IAM();
const dynamodb = new AWS.DynamoDB.DocumentClient();
const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json());

const COMPLIANCE_THRESHOLDS = {
  cbn: { maxIdleDays: 90, label: 'CBN Cybersecurity Framework' },
  nist: { maxIdleDays: 90, label: 'NIST SP 800-53 (AC-2)' },
  iso27001: { maxIdleDays: 180, label: 'ISO 27001 (A.9.2.5)' },
  pciDss: { maxIdleDays: 90, label: 'PCI-DSS Req 8.1.4' },
  ndpr: { maxIdleDays: 90, label: 'NDPR (Nigeria Data Protection)' },
};

function evaluateCompliance(idleDays, keyStatus) {
  const compliance = {};
  for (const [standard, config] of Object.entries(COMPLIANCE_THRESHOLDS)) {
    const exceeds = idleDays > config.maxIdleDays;
    const isActive = keyStatus === 'active';
    compliance[standard] = {
      standard: config.label,
      passed: !(exceeds && isActive),
      detail: exceeds && isActive
        ? `Key idle ${idleDays}d exceeds ${config.maxIdleDays}d limit`
        : `Compliant (idle ${idleDays}d, limit ${config.maxIdleDays}d)`,
    };
  }
  return compliance;
}

app.get('/health', (req, res) => res.json({ status: 'ok' }));

app.post('/api/v1/ghostidentity/scan', async (req, res) => {
  const scanId = uuidv4();
  logger.info(`Starting scan ${scanId}`);
  setImmediate(async () => {
    try {
      const users = await iam.listUsers().promise();
      for (const user of users.Users) {
        const keys = await iam.listAccessKeys({ UserName: user.UserName }).promise();
        for (const key of keys.AccessKeyMetadata) {
          const lastUsed = await iam.getAccessKeyLastUsed({ AccessKeyId: key.AccessKeyId }).promise();
          const lastDate = lastUsed.AccessKeyLastUsed?.LastUsedDate;
          if (lastDate && (Date.now() - lastDate) > 90 * 24 * 3600 * 1000) {
            const idleDays = Math.round((Date.now() - lastDate) / (24 * 3600 * 1000));
            const compliance = evaluateCompliance(idleDays, 'active');
            await dynamodb.put({
              TableName: 'GhostIdentities',
              Item: {
                keyId: key.AccessKeyId,
                userName: user.UserName,
                scanId,
                discoveredAt: new Date().toISOString(),
                status: 'active',
                lastUsedDays: idleDays,
                keyCreatedDate: key.CreateDate ? key.CreateDate.toISOString() : null,
                compliance,
              }
            }).promise();
          }
        }
      }
      logger.info(`Scan ${scanId} done`);
    } catch (err) {
      logger.error(`Scan ${scanId} failed: ${err.message}`);
    }
  });
  res.json({ scan_id: scanId, status: 'started' });
});

app.get('/api/v1/ghostidentity/identities', async (req, res) => {
  const result = await dynamodb.scan({ TableName: 'GhostIdentities' }).promise();
  const items = result.Items.map(item => {
    if (!item.compliance && item.lastUsedDays) {
      item.compliance = evaluateCompliance(item.lastUsedDays, item.status);
    }
    if (!item.compliance && item.status === 'active') {
      item.compliance = evaluateCompliance(91, item.status);
    }
    return item;
  });
  res.json(items);
});

app.post('/api/v1/ghostidentity/revoke/:keyId', async (req, res) => {
  const { keyId } = req.params;
  const { reason } = req.body;
  const item = await dynamodb.get({ TableName: 'GhostIdentities', Key: { keyId } }).promise();
  if (!item.Item) return res.status(404).json({ error: 'Not found' });
  await iam.deleteAccessKey({ UserName: item.Item.userName, AccessKeyId: keyId }).promise();
  await dynamodb.update({
    TableName: 'GhostIdentities',
    Key: { keyId },
    UpdateExpression: 'set #status = :s, revokedAt = :ts',
    ExpressionAttributeNames: { '#status': 'status' },
    ExpressionAttributeValues: { ':s': 'revoked', ':ts': new Date().toISOString() }
  }).promise();
  res.json({ status: 'revoked' });
});

const port = process.env.PORT || 8084;
app.listen(port, () => logger.info(`GhostIdentity listening on ${port}`));