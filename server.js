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
      item_id: webhookData.item_id,
      user_id: webhookData.user_id,
      timestamp: new Date().toISOString()
    });

    // Handle different webhook types
    switch (webhookData.webhook_type) {
      case 'LINK':
        handleLinkWebhook(webhookData);
        break;
      case 'TRANSACTIONS':
        handleTransactionsWebhook(webhookData);
        break;
      case 'ITEM':
        handleItemWebhook(webhookData);
        break;
      default:
        console.log(`Unhandled webhook type: ${webhookData.webhook_type}`);
    }

    // Always respond with 200 to acknowledge receipt
    res.status(200).json({ received: true });

  } catch (error) {
    console.error('Error processing webhook:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// LINK webhook handler
function handleLinkWebhook(data) {
  console.log(`Link webhook - Code: ${data.webhook_code}`);
  
  // Handle Link Events (they come as an array in the events property)
  if (data.events && Array.isArray(data.events)) {
    console.log(`Processing ${data.events.length} Link events`);
    
    data.events.forEach((event, index) => {
      console.log(`Event ${index + 1}/${data.events.length}:`, {
        event_id: event.event_id,
        event_name: event.event_name,
        timestamp: event.timestamp
      });
      
      handleLinkEvent(event, data);
    });
  } else {
    console.log('No events array found in LINK webhook');
  }
}

// Link Event handler
function handleLinkEvent(event, webhookData) {
  const metadata = event.event_metadata || {};
  
  console.log(`Link Event - ${event.event_name}:`, {
    event_id: event.event_id,
    event_name: event.event_name,
    timestamp: event.timestamp,
    user_id: webhookData.user_id,
    link_session_id: webhookData.link_session_id,
    request_id: metadata.request_id
  });

  switch (event.event_name) {
    case 'OPEN':
      console.log('Link opened');
      // Track that user started the Link flow
      break;
      
    case 'SEARCH_INSTITUTION':
      console.log('User searched for institution:', metadata.institution_search_query);
      // Track institution search behavior
      break;
      
    case 'SELECT_INSTITUTION':
      console.log('Institution selected:', {
        institution_id: metadata.institution_id,
        institution_name: metadata.institution_name
      });
      // Track which institutions users select
      break;
      
    case 'SUBMIT_CREDENTIALS':
      console.log('Credentials submitted for:', metadata.institution_name);
      // Track credential submission attempts
      break;
      
    case 'SUBMIT_MFA':
      console.log('MFA submitted:', {
        institution_name: metadata.institution_name,
        mfa_type: metadata.mfa_type
      });
      // Track MFA completion
      break;
      
    case 'TRANSITION_VIEW':
      console.log('View transition:', {
        view_name: metadata.view_name,
        exit_status: metadata.exit_status
      });
      // Track user flow through Link
      break;
      
    case 'CONNECT_NEW_INSTITUTION':
      console.log('New institution connected:', metadata.institution_name);
      // Track successful new connections
      break;
      
    case 'SUCCESS':
      console.log('Link flow completed successfully:', {
        institution_id: metadata.institution_id,
        institution_name: metadata.institution_name,
        accounts: metadata.accounts?.map(acc => ({
          id: acc.id,
          name: acc.name,
          type: acc.type,
          subtype: acc.subtype
        }))
      });
      // Handle successful Link completion
      break;
      
    case 'EXIT':
      console.log('Link exited:', {
        exit_status: metadata.exit_status,
        institution_id: metadata.institution_id,
        institution_name: metadata.institution_name
      });
      // Track Link exits
      break;
      
    case 'ERROR':
      console.error('Link error occurred:', {
        error_type: metadata.error_type,
        error_code: metadata.error_code,
        error_message: metadata.error_message,
        institution_id: metadata.institution_id,
        institution_name: metadata.institution_name
      });
      // Track and handle Link errors
      break;
      
    case 'FAIL_OAUTH':
      console.log('OAuth failed:', {
        institution_name: metadata.institution_name,
        error_type: metadata.error_type,
        error_code: metadata.error_code
      });
      // Track OAuth failures
      break;
      
    case 'IDENTITY_VERIFICATION_START_STEP':
      console.log('Identity verification step started:', metadata.step);
      break;
      
    case 'IDENTITY_VERIFICATION_PASS_STEP':
      console.log('Identity verification step passed:', metadata.step);
      break;
      
    case 'IDENTITY_VERIFICATION_FAIL_STEP':
      console.log('Identity verification step failed:', {
        step: metadata.step,
        error_type: metadata.error_type,
        error_code: metadata.error_code
      });
      break;
      
    case 'IDENTITY_VERIFICATION_PENDING_REVIEW_STEP':
      console.log('Identity verification pending review:', metadata.step);
      break;

    default:
      console.log(`Unhandled Link event: ${event.event_name}`, {
        event_id: event.event_id,
        metadata: metadata
      });
  }
}
function handleTransactionsWebhook(data) {
  console.log(`Transactions webhook - Code: ${data.webhook_code}`);
  
  switch (data.webhook_code) {
    case 'INITIAL_UPDATE':
      console.log('Initial transaction data available');
      // Fetch initial transactions
      break;
    case 'HISTORICAL_UPDATE':
      console.log('Historical transaction data available');
      // Fetch historical transactions
      break;
    case 'DEFAULT_UPDATE':
      console.log('New transaction data available');
      // Fetch new transactions
      break;
    case 'TRANSACTIONS_REMOVED':
      console.log('Transactions removed:', data.removed_transactions);
      // Handle removed transactions
      break;
  }
}

function handleItemWebhook(data) {
  console.log(`Item webhook - Code: ${data.webhook_code}`);
  
  switch (data.webhook_code) {
    case 'ERROR':
      console.error('Item error:', data.error);
      // Handle item errors (e.g., expired credentials)
      break;
    case 'PENDING_EXPIRATION':
      console.warn('Item access will expire soon');
      // Notify user to re-authenticate
      break;
    case 'USER_PERMISSION_REVOKED':
      console.log('User revoked access');
      // Handle permission revocation
      break;
    case 'WEBHOOK_UPDATE_ACKNOWLEDGED':
      console.log('Webhook URL update acknowledged');
      break;
  }
}

function handleAuthWebhook(data) {
  console.log(`Auth webhook - Code: ${data.webhook_code}`);
  
  switch (data.webhook_code) {
    case 'AUTOMATICALLY_VERIFIED':
      console.log('Account automatically verified');
      break;
    case 'VERIFICATION_EXPIRED':
      console.log('Account verification expired');
      break;
  }
}

function handleIdentityWebhook(data) {
  console.log(`Identity webhook - Code: ${data.webhook_code}`);
  
  switch (data.webhook_code) {
    case 'DEFAULT_UPDATE':
      console.log('Identity data available');
      // Fetch identity information
      break;
  }
}

function handleAssetsWebhook(data) {
  console.log(`Assets webhook - Code: ${data.webhook_code}`);
  
  switch (data.webhook_code) {
    case 'PRODUCT_READY':
      console.log('Asset report ready');
      // Fetch asset report
      break;
    case 'ERROR':
      console.error('Asset report error:', data.error);
      break;
  }
}

// Health check endpoint
app.get('/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

// Start server
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  
  if (!PLAID_WEBHOOK_SECRET) {
    console.warn('⚠️  PLAID_WEBHOOK_SECRET not set - webhook verification disabled');
  }
});

module.exports = app;