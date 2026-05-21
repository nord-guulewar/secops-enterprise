const express = require('express');
const AWS = require('aws-sdk');
const { v4: uuidv4 } = require('uuid');
const winston = require('winston');
const helmet = require('helmet');
const cors = require('cors');

// Logger
const logger = winston.createLogger({
  level: 'info',
  format: winston.format.json(),
  transports: [new winston.transports.Console({ format: winston.format.simple() })]
});

// Configure AWS (for local DynamoDB if needed)
const isLocal = process.env.DYNAMODB_ENDPOINT || process.env.IS_OFFLINE;
if (isLocal) {
  AWS.config.update({
    endpoint: process.env.DYNAMODB_ENDPOINT || 'http://dynamodb-local:8000',
    region: 'us-east-1'
  });
}

const iam = new AWS.IAM();
const dynamodb = new AWS.DynamoDB.DocumentClient();

const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json());

// Health check
app.get('/health', (req, res) => res.json({ status: 'ok' }));

// Create table if not exists (idempotent)
const createTable = async () => {
  const dynamoDB = new AWS.DynamoDB({ endpoint: AWS.config.endpoint, region: 'us-east-1' });
  const params = {
    TableName: 'GhostIdentities',
    KeySchema: [{ AttributeName: 'keyId', KeyType: 'HASH' }],
    AttributeDefinitions: [{ AttributeName: 'keyId', AttributeType: 'S' }],
    ProvisionedThroughput: { ReadCapacityUnits: 5, WriteCapacityUnits: 5 }
  };
  try {
    await dynamoDB.createTable(params).promise();
    logger.info('Table created');
  } catch (err) {
    if (err.code !== 'ResourceInUseException') {
      logger.error('Table creation error:', err);
    }
  }
};
createTable();

// Scan for ghost identities (asynchronous)
app.post('/api/v1/ghostidentity/scan', async (req, res) => {
  const scanId = uuidv4();
  logger.info(`Scan started: ${scanId}`);
  setImmediate(async () => {
    try {
      let ghosts = [];
      let marker;
      do {
        const users = await iam.listUsers({ Marker: marker }).promise();
        for (const user of users.Users) {
          const keys = await iam.listAccessKeys({ UserName: user.UserName }).promise();
          for (const key of keys.AccessKeyMetadata) {
            const lastUsed = await iam.getAccessKeyLastUsed({ AccessKeyId: key.AccessKeyId }).promise();
            const lastDate = lastUsed.AccessKeyLastUsed?.LastUsedDate;
            if (lastDate && (Date.now() - lastDate.getTime()) > 90 * 24 * 3600 * 1000) {
              ghosts.push({
                keyId: key.AccessKeyId,
                userName: user.UserName,
                lastUsedDays: Math.round((Date.now() - lastDate.getTime()) / (24 * 3600 * 1000))
              });
            }
          }
        }
        marker = users.Marker;
      } while (marker);
      for (const ghost of ghosts) {
        await dynamodb.put({
          TableName: 'GhostIdentities',
          Item: { ...ghost, scanId, discoveredAt: new Date().toISOString(), status: 'active' }
        }).promise();
      }
      logger.info(`Scan ${scanId} completed. Found ${ghosts.length} ghosts.`);
    } catch (err) {
      logger.error(`Scan ${scanId} failed: ${err.message}`);
    }
  });
  res.json({ scan_id: scanId, status: 'started' });
});

// Evaluate compliance standards for a ghost identity
function evaluateCompliance(ghost) {
  const days = ghost.lastUsedDays || 0;
  const standards = [];

  // CBN: Access keys must be rotated within 90 days
  const cbnKeyAge = days <= 90;
  standards.push({
    standard: 'CBN',
    passed: cbnKeyAge,
    checks: [
      { name: 'Key Age <= 90 Days', passed: cbnKeyAge, detail: `Last used ${days} days ago` },
      { name: 'Key Status Active', passed: ghost.status === 'active', detail: `Status: ${ghost.status}` }
    ]
  });

  // PCI-DSS: Dormant credentials must be disabled within 90 days
  const pciDormant = days <= 90;
  standards.push({
    standard: 'PCI-DSS v4.0',
    passed: pciDormant,
    checks: [
      { name: 'No Dormant Credentials (Req 8.1.4)', passed: pciDormant, detail: `Unused for ${days} days` }
    ]
  });

  // NIST: Key rotation per SP 800-63B
  const nistRotation = days <= 365;
  standards.push({
    standard: 'NIST SP 800-63B',
    passed: nistRotation,
    checks: [
      { name: 'Annual Key Rotation', passed: nistRotation, detail: `Last used ${days} days ago` }
    ]
  });

  return {
    standards,
    overall_compliant: standards.every(s => s.passed)
  };
}

// List active ghosts
app.get('/api/v1/ghostidentity/identities', async (req, res) => {
  try {
    const result = await dynamodb.scan({
      TableName: 'GhostIdentities',
      FilterExpression: '#status = :status',
      ExpressionAttributeNames: { '#status': 'status' },
      ExpressionAttributeValues: { ':status': 'active' }
    }).promise();
    const items = result.Items.map(item => ({
      ...item,
      ...evaluateCompliance(item)
    }));
    res.json(items);
  } catch (err) {
    logger.error(err);
    res.status(500).json({ error: 'Database error' });
  }
});

// Revoke a ghost key
app.post('/api/v1/ghostidentity/revoke/:keyId', async (req, res) => {
  const { keyId } = req.params;
  const { reason } = req.body;
  try {
    const item = await dynamodb.get({ TableName: 'GhostIdentities', Key: { keyId } }).promise();
    if (!item.Item || item.Item.status !== 'active') {
      return res.status(404).json({ error: 'Key not found or already revoked' });
    }
    await iam.deleteAccessKey({ UserName: item.Item.userName, AccessKeyId: keyId }).promise();
    await dynamodb.update({
      TableName: 'GhostIdentities',
      Key: { keyId },
      UpdateExpression: 'set #status = :s, revokedAt = :ts, revocationReason = :reason',
      ExpressionAttributeNames: { '#status': 'status' },
      ExpressionAttributeValues: {
        ':s': 'revoked',
        ':ts': new Date().toISOString(),
        ':reason': reason || 'Manual revocation'
      }
    }).promise();
    res.json({ status: 'revoked', keyId });
  } catch (err) {
    logger.error(`Revoke failed: ${err.message}`);
    res.status(500).json({ error: err.message });
  }
});

const PORT = process.env.PORT || 8084;
app.listen(PORT, () => logger.info(`GhostIdentity listening on port ${PORT}`));