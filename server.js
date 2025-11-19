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

    // Parse the JSON body
    const webhookData = JSON.parse(body);
    
    console.log('Received Plaid webhook:', {
      webhook_type: webhookData.webhook_type,
      webhook_code: webhookData.webhook_code,
      timestamp: new Date().toISOString()
    });

    // Handle LINK webhooks
    if (webhookData.webhook_type === 'LINK') {
      if (webhookData.webhook_code === 'SESSION_FINISHED') {
        handleSessionFinished(webhookData);
      } else if (webhookData.events && Array.isArray(webhookData.events)) {
        handleLinkEvents(webhookData);
      } else {
        console.log('Unknown LINK webhook format:', JSON.stringify(webhookData, null, 2));
      }
    } else {
      console.log(`Unhandled webhook type: ${webhookData.webhook_type}`, JSON.stringify(webhookData, null, 2));
    }

    // Always respond with 200 to acknowledge receipt
    res.status(200).json({ received: true });

  } catch (error) {
    console.error('Error processing webhook:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Handle SESSION_FINISHED webhooks
function handleSessionFinished(data) {
  console.log('Session finished:', {
    status: data.status,
    link_session_id: data.link_session_id,
    link_token: data.link_token,
    public_tokens: data.public_tokens,
    environment: data.environment
  });

  if (data.status === 'success') {
    console.log(`✅ Link session completed successfully with ${data.public_tokens.length} public token(s)`);
    // Handle successful session completion
    // You can exchange public tokens for access tokens here
  } else {
    console.log(`❌ Link session failed with status: ${data.status}`);
    // Handle failed session
  }
}

// Handle EVENTS webhooks
function handleLinkEvents(data) {
  console.log(`Processing ${data.events.length} Link events`);
  
  data.events.forEach((event, index) => {
    console.log(`Event ${index + 1}/${data.events.length}:`, {
      event_id: event.event_id,
      event_name: event.event_name,
      timestamp: event.timestamp
    });
    
    handleLinkEvent(event, data);
  });
}

// Individual event handler
function handleLinkEvent(event, webhookData) {
  const metadata = event.event_metadata || {};
  
  console.log(`📱 ${event.event_name}:`, {
    event_id: event.event_id,
    timestamp: event.timestamp,
    user_id: webhookData.user_id,
    link_session_id: webhookData.link_session_id,
    request_id: metadata.request_id
  });

  switch (event.event_name) {
    case 'OPEN':
      console.log('🚀 Link opened');
      break;
      
    case 'SELECT_INSTITUTION':
      console.log('🏦 Institution selected:', {
        institution_id: metadata.institution_id,
        institution_name: metadata.institution_name
      });
      break;
      
    case 'SUBMIT_CREDENTIALS':
      console.log('🔑 Credentials submitted for:', metadata.institution_name);
      break;
      
    case 'SUBMIT_MFA':
      console.log('🔐 MFA submitted:', {
        institution_name: metadata.institution_name,
        mfa_type: metadata.mfa_type
      });
      break;
      
    case 'SUCCESS':
      console.log('✅ Link flow completed successfully:', {
        institution_id: metadata.institution_id,
        institution_name: metadata.institution_name
      });
      break;
      
    case 'EXIT':
      console.log('👋 Link exited:', {
        exit_status: metadata.exit_status,
        institution_name: metadata.institution_name
      });
      break;
      
    case 'ERROR':
      console.error('❌ Link error occurred:', {
        error_type: metadata.error_type,
        error_code: metadata.error_code,
        error_message: metadata.error_message,
        institution_name: metadata.institution_name
      });
      break;

    default:
      console.log(`🔍 Event: ${event.event_name}`, metadata);
  }
}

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