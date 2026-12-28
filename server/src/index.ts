import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { adminRoutes } from './routes/admin';
import { clientRoutes } from './routes/client';
import type { Env } from './types';

export { IpLimiter } from './durable/ip-limiter';
export { LicenseGate } from './durable/license-gate';

const app = new Hono<{ Bindings: Env }>();

// Strict CORS for the Admin Dashboard (native EXE clients don't need browser CORS)
app.use('/api/*', async (c, next) => {
  const allowed = (c.env.ALLOWED_ORIGINS ?? 'http://localhost:5173,http://127.0.0.1:5173')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const middleware = cors({
    origin: (origin) => {
      if (!origin) return '';
      return allowed.includes(origin) ? origin : '';
    },
    allowMethods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
    allowHeaders: ['Content-Type', 'Authorization', 'X-LAUTH-Admin'],
    credentials: true,
    maxAge: 86400,
  });

  return middleware(c, next);
});

app.get('/health', (c) =>
  c.json({
    service: 'l-auth-server',
    status: 'ok',
    time: Math.floor(Date.now() / 1000),
  })
);

app.route('/api', clientRoutes);
app.route('/api/admin', adminRoutes);

app.notFound((c) => c.json({ error: 'Not Found' }, 404));

app.onError((err, c) => {
  console.error('[L_AUTH Server Error]', err);
  return c.json(
    {
      error: 'Internal Server Error',
    },
    500
  );
});

export default app;
