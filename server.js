const express = require('express');
const crypto = require('crypto');
const app = express();

// Middleware to capture raw body for webhook verification
app.use('/webhooks/plaid', express.raw({ type: 'application/json' }));
app.use(express.json()); // For other routes

const PORT = process.env.PORT || 3000;
const PLAID_WEBHOOK_SECRET = process.env.PLAID_WEBHOOK_SECRET;

// Webhook verification function
function verifyWebhookSignature(body, signature, secret) {
  if (!signature || !secret) {
    return false;
  }

  const expectedSignature = crypto
    .createHmac('sha256', secret)
    .update(body, 'utf8')
    .digest('hex');

  // Compare signatures using timingSafeEqual to prevent timing attacks
  const providedSignature = signature.replace('sha256=', '');
  
  return crypto.timingSafeEqual(
    Buffer.from(expectedSignature, 'hex'),
    Buffer.from(providedSignature, 'hex')
  );
}

// Plaid webhook endpoint
app.post('/webhooks/plaid', (req, res) => {
  try {
    const signature = req.get('Plaid-Verification') || req.get('X-Plaid-Verification');
    const body = req.body;

    // Verify webhook signature if secret is configured
    if (PLAID_WEBHOOK_SECRET) {
      if (!verifyWebhookSignature(body, signature, PLAID_WEBHOOK_SECRET)) {
        console.error('Invalid webhook signature');
        return res.status(401).json({ error: 'Invalid signature' });
      }
    } else {
      console.warn('PLAID_WEBHOOK_SECRET not set - webhook verification disabled');
    }

    // Parse and log the raw JSON body
    const webhookData = JSON.parse(body);
    console.log('Received Plaid webhook:', JSON.stringify(webhookData, null, 2));

    // Always respond with 200 to acknowledge receipt
    res.status(200).json({ received: true });

  } catch (error) {
    console.error('Error processing webhook:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Health check endpoint
app.get('/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

// Start server
app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`📨 Webhook endpoint: http://localhost:${PORT}/webhooks/plaid`);
  console.log(`💚 Health check: http://localhost:${PORT}/health`);
  
  if (!PLAID_WEBHOOK_SECRET) {
    console.warn('⚠️  PLAID_WEBHOOK_SECRET not set - webhook verification disabled');
  }
});

module.exports = app;