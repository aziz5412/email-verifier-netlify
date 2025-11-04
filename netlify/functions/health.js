exports.handler = async (event, context) => {
  return {
    statusCode: 200,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'no-cache'
    },
    body: JSON.stringify({
      status: 'ok',
      message: 'Email Verifier API is running',
      version: '1.0',
      platform: 'Netlify Functions',
      timestamp: new Date().toISOString()
    })
  };
};