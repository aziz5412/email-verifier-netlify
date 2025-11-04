const dns = require('dns').promises;
const net = require('net');

// Configuration
const SMTP_TIMEOUT = 5000; // 5 seconds
const DNS_TIMEOUT = 3000;  // 3 seconds

// Validation regex
const EMAIL_REGEX = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

// Known disposable email domains
const DISPOSABLE_DOMAINS = [
  'tempmail.com', 'guerrillamail.com', '10minutemail.com',
  'throwaway.email', 'mailinator.com', 'maildrop.cc',
  'temp-mail.org', 'getnada.com', 'trashmail.com',
  'sharklasers.com', 'guerrillamail.info', 'grr.la',
  'guerrillamail.biz', 'guerrillamail.de', 'spam4.me'
];

// Role-based email prefixes
const ROLE_NAMES = [
  'admin', 'info', 'support', 'sales', 'contact',
  'help', 'office', 'hello', 'team', 'noreply',
  'webmaster', 'postmaster', 'abuse', 'security'
];

/**
 * Check email syntax
 */
function checkSyntax(email) {
  return EMAIL_REGEX.test(email);
}

/**
 * Check if domain is disposable
 */
function checkDisposable(domain) {
  const lowerDomain = domain.toLowerCase();
  return DISPOSABLE_DOMAINS.some(d => lowerDomain.endsWith(d));
}

/**
 * Check if email is role-based
 */
function checkRoleBased(email) {
  const localPart = email.split('@')[0].toLowerCase();
  return ROLE_NAMES.includes(localPart);
}

/**
 * Check DNS A records with timeout
 */
async function checkDNS(domain) {
  try {
    await Promise.race([
      dns.resolve(domain, 'A'),
      new Promise((_, reject) => 
        setTimeout(() => reject(new Error('DNS timeout')), DNS_TIMEOUT)
      )
    ]);
    return true;
  } catch (error) {
    return false;
  }
}

/**
 * Check MX records with timeout
 */
async function checkMX(domain) {
  try {
    const records = await Promise.race([
      dns.resolveMx(domain),
      new Promise((_, reject) => 
        setTimeout(() => reject(new Error('MX timeout')), DNS_TIMEOUT)
      )
    ]);
    
    if (records && records.length > 0) {
      // Sort by priority (lower is better)
      const sorted = records.sort((a, b) => a.priority - b.priority);
      return { 
        success: true, 
        host: sorted[0].exchange.replace(/\.$/, '') // Remove trailing dot
      };
    }
    return { success: false, host: null };
  } catch (error) {
    return { success: false, host: null };
  }
}

/**
 * SMTP connection check (simplified for serverless)
 */
async function checkSMTP(mxHost) {
  return new Promise((resolve) => {
    const socket = net.createConnection(25, mxHost);
    
    const timeout = setTimeout(() => {
      socket.destroy();
      resolve(null); // Unknown
    }, SMTP_TIMEOUT);

    socket.on('connect', () => {
      clearTimeout(timeout);
      socket.destroy();
      resolve(true); // Mail server responding
    });

    socket.on('error', () => {
      clearTimeout(timeout);
      socket.destroy();
      resolve(null); // Unknown (server might be blocking)
    });

    socket.on('timeout', () => {
      clearTimeout(timeout);
      socket.destroy();
      resolve(null);
    });
  });
}

/**
 * Check if domain uses catch-all
 */
function checkCatchAll(domain) {
  // Common catch-all domains
  const catchAllDomains = [
    'icloud.com', 'me.com', 'mac.com',
    'hotmail.com', 'outlook.com', 'live.com'
  ];
  
  const lowerDomain = domain.toLowerCase();
  return catchAllDomains.some(d => lowerDomain.endsWith(d));
}

/**
 * Verify a single email address
 */
async function verifySingleEmail(email) {
  const result = {
    email: email,
    status: 'invalid',
    score: 0,
    issues: [],
    checks: {
      syntax: false,
      dns: false,
      hasMX: false,
      smtp: null,
      disposable: false,
      roleBased: false,
      catchAll: false
    }
  };

  try {
    // 1. SYNTAX CHECK (instant)
    result.checks.syntax = checkSyntax(email);
    if (!result.checks.syntax) {
      result.issues.push('Invalid format');
      return result;
    }
    result.score += 20;

    const [localPart, domain] = email.split('@');

    // 2. DISPOSABLE CHECK (instant)
    result.checks.disposable = checkDisposable(domain);
    if (result.checks.disposable) {
      result.issues.push('Disposable email');
      result.score -= 30;
      result.status = 'risky';
    }

    // 3. ROLE-BASED CHECK (instant)
    result.checks.roleBased = checkRoleBased(email);
    if (result.checks.roleBased) {
      result.issues.push('Role-based email');
      result.score -= 10;
    }

    // 4. DNS CHECK (async with timeout)
    result.checks.dns = await checkDNS(domain);
    if (!result.checks.dns) {
      result.issues.push('Domain not found');
      result.status = 'invalid';
      return result;
    }
    result.score += 15;

    // 5. MX CHECK (async with timeout)
    const mxResult = await checkMX(domain);
    result.checks.hasMX = mxResult.success;
    
    if (!mxResult.success) {
      result.issues.push('No mail server');
      result.status = 'invalid';
      return result;
    }
    result.score += 15;

    // 6. SMTP CHECK (async with timeout)
    const smtpResult = await checkSMTP(mxResult.host);
    result.checks.smtp = smtpResult;
    
    if (smtpResult === true) {
      result.score += 40;
    } else if (smtpResult === false) {
      result.issues.push('Mail server rejected');
      result.score -= 10;
    } else {
      // Unknown (server might be blocking verification)
      result.score += 20;
    }

    // 7. CATCH-ALL CHECK (instant)
    result.checks.catchAll = checkCatchAll(domain);
    if (result.checks.catchAll) {
      result.issues.push('Catch-all domain');
      result.score -= 10;
    }

    // FINAL SCORE CALCULATION
    result.score = Math.max(0, Math.min(100, result.score));

    // STATUS DETERMINATION
    if (result.score >= 75) {
      result.status = 'valid';
    } else if (result.score >= 50) {
      result.status = 'risky';
    } else {
      result.status = 'invalid';
    }

    return result;

  } catch (error) {
    result.issues.push(`Verification error: ${error.message}`);
    result.status = 'invalid';
    return result;
  }
}

/**
 * Netlify Function Handler
 */
exports.handler = async (event, context) => {
  // Handle CORS preflight
  if (event.httpMethod === 'OPTIONS') {
    return {
      statusCode: 200,
      headers: {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Cache-Control': 'no-cache'
      },
      body: ''
    };
  }

  // Only allow POST requests
  if (event.httpMethod !== 'POST') {
    return {
      statusCode: 405,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*'
      },
      body: JSON.stringify({ 
        success: false, 
        error: 'Method not allowed. Use POST.' 
      })
    };
  }

  try {
    // Parse request body
    const body = JSON.parse(event.body || '{}');
    const emails = body.emails;

    // Validate input
    if (!emails || !Array.isArray(emails)) {
      return {
        statusCode: 400,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*'
        },
        body: JSON.stringify({
          success: false,
          error: 'Please provide an array of emails'
        })
      };
    }

    if (emails.length === 0) {
      return {
        statusCode: 400,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*'
        },
        body: JSON.stringify({
          success: false,
          error: 'Email array is empty'
        })
      };
    }

    // Limit batch size (Netlify has 10-second timeout)
    if (emails.length > 10) {
      return {
        statusCode: 400,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*'
        },
        body: JSON.stringify({
          success: false,
          error: 'Maximum 10 emails per request (Netlify limit)'
        })
      };
    }

    // Process all emails in parallel
    const results = await Promise.all(
      emails.map(email => verifySingleEmail(email.trim()))
    );

    // Return successful response
    return {
      statusCode: 200,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'no-cache'
      },
      body: JSON.stringify({
        success: true,
        count: results.length,
        results: results
      })
    };

  } catch (error) {
    console.error('Verification error:', error);
    
    return {
      statusCode: 500,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*'
      },
      body: JSON.stringify({
        success: false,
        error: `Server error: ${error.message}`
      })
    };
  }
};