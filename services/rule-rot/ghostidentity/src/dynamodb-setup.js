const AWS = require('aws-sdk');

const endpoint = process.env.DYNAMODB_ENDPOINT || 'http://dynamodb-local:8000';
const dynamodb = new AWS.DynamoDB({ endpoint, region: 'us-east-1' });

const params = {
  TableName: 'GhostIdentities',
  KeySchema: [{ AttributeName: 'keyId', KeyType: 'HASH' }],
  AttributeDefinitions: [{ AttributeName: 'keyId', AttributeType: 'S' }],
  ProvisionedThroughput: { ReadCapacityUnits: 5, WriteCapacityUnits: 5 }
};

dynamodb.createTable(params, (err, data) => {
  if (err && err.code !== 'ResourceInUseException') {
    console.error('Error creating table:', err);
  } else {
    console.log('Table created or already exists');
  }
});