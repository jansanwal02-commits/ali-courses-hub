// Email OTP delivery via Resend REST API (works natively in Vercel serverless with fetch).
// Configure RESEND_API_KEY and FROM_EMAIL in Vercel Environment Variables.

export function isEmailConfigured() {
  return Boolean(process.env.RESEND_API_KEY && process.env.FROM_EMAIL);
}

export async function sendOtpEmail({ to, code, role }) {
  const apiKey = process.env.RESEND_API_KEY || '';
  const from = process.env.FROM_EMAIL || '';

  if (!apiKey || !from) {
    // Allow local/preview testing when Resend is not configured yet, never in Vercel production.
    if (process.env.VERCEL === '1' || process.env.NODE_ENV === 'production') {
      throw new Error('Email service is not configured. Set RESEND_API_KEY and FROM_EMAIL.');
    }
    return { sent: false, previewCode: code };
  }

  const label = role === 'admin' ? 'Admin' : 'Member';
  const subject = `ALI COURSES HUB — Your ${label} Verification Code`;
  const text = [
    `Your ${label.toLowerCase()} login verification code for ALI COURSES HUB is:`,
    '',
    code,
    '',
    'This code expires in 10 minutes. If you did not try to sign in, you can ignore this email.',
  ].join('\n');

  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from,
      to: [to],
      subject,
      text,
    }),
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => '');
    throw new Error(`Unable to send OTP email (${response.status}). ${detail.slice(0, 120)}`);
  }

  return { sent: true };
}
