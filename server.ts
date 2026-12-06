import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import { db } from './server/db.ts';
import type { FurnitureCategory, UserRole, UserSession } from './src/types.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!SESSION_SECRET) {
  throw new Error('SESSION_SECRET environment variable is required');
}

interface AuthenticatedRequest extends Request {
  user?: UserSession;
}

function signToken(adminId: number): string {
  const payload = `${adminId}.${Date.now()}`;
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('hex');
  return `${payload}.${sig}`;
}

function verifyToken(token: string): number | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [idStr, issuedStr, sig] = parts;
  const payload = `${idStr}.${issuedStr}`;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(sig, 'hex'), Buffer.from(expected, 'hex'))) {
    return null;
  }
  const adminId = Number(idStr);
  return Number.isFinite(adminId) ? adminId : null;
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx > -1) {
      const k = part.slice(0, eqIdx).trim();
      const v = decodeURIComponent(part.slice(eqIdx + 1).trim());
      cookies[k] = v;
    }
  }
  return cookies;
}

function extractToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[COOKIE_NAME] || null;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = extractToken(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required. Please log in.' });
    return;
  }
  const adminId = verifyToken(token);
  if (!adminId) {
    res.status(401).json({ error: 'Invalid or expired session. Please log in again.' });
    return;
  }
  const user = db.getUserById(adminId);
  if (!user) {
    res.status(401).json({ error: 'User account not found.' });
    return;
  }
  req.user = user;
  next();
}

function requireRoles(...roles: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (!roles.includes(req.user.Role)) {
      res.status(403).json({
        error: `Access denied. Required role: ${roles.join(' or ')}. Your role: ${req.user.Role}.`,
      });
      return;
    }
    next();
  };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '5mb' }));

  // --- AUTH ROUTES ---
  app.post('/api/auth/login', (req: Request, res: Response) => {
    const { username, password } = req.body ?? {};
    if (typeof username !== 'string' || typeof password !== 'string' || !username.trim() || !password) {
      res.status(400).json({ error: 'Username and password are required.' });
      return;
    }
    const user = db.authenticate(username, password);
    if (!user) {
      res.status(401).json({ error: 'Invalid username or password. Please check your credentials.' });
      return;
    }
    const token = signToken(user.Admin_ID);
    res.setHeader(
      'Set-Cookie',
      `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${60 * 60 * 24 * 7}`
    );
    res.json({ user, token });
  });

  app.post('/api/auth/logout', (_req: Request, res: Response) => {
    res.setHeader('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0`);
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json({ user: req.user });
  });

  // --- DASHBOARD ---
  app.get('/api/dashboard', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    res.json(db.getDashboardSummary());
  });

  // --- FURNITURE MODULE ---
  app.get('/api/furniture', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    res.json({ items: db.listFurniture() });
  });

  app.post(
    '/api/furniture',
    requireAuth,
    requireRoles('Admin', 'Shop Owner', 'Inventory Manager'),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        const { SKU, Name, Category, Price, Cost_Price, Quantity, Material, Dimensions, Reorder_Level, Warehouse_Zone } =
          req.body ?? {};
        if (!Name || typeof Name !== 'string' || !Name.trim()) {
          res.status(400).json({ error: 'Furniture name is required.' });
          return;
        }
        if (typeof Price !== 'number' || Number.isNaN(Price) || Price <= 0) {
          res.status(400).json({ error: 'Price must be a positive number.' });
          return;
        }
        if (typeof Quantity !== 'number' || Number.isNaN(Quantity) || Quantity < 0) {
          res.status(400).json({ error: 'Quantity cannot be negative.' });
          return;
        }
        const created = db.createFurniture({
          SKU: String(SKU || ''),
          Name,
          Category: (Category as FurnitureCategory) || 'Sofas & Seating',
          Price,
          Cost_Price: typeof Cost_Price === 'number' && Cost_Price > 0 ? Cost_Price : undefined,
          Quantity,
          Material: String(Material || 'Solid Hardwood'),
          Dimensions: String(Dimensions || 'Standard'),
          Reorder_Level: typeof Reorder_Level === 'number' ? Reorder_Level : 3,
          Warehouse_Zone: String(Warehouse_Zone || 'Zone A-1'),
        });
        res.status(201).json({ item: created });
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  app.put(
    '/api/furniture/:id',
    requireAuth,
    requireRoles('Admin', 'Shop Owner', 'Inventory Manager'),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        const id = Number(req.params.id);
        const { Price, Cost_Price, Quantity } = req.body ?? {};
        if (Price !== undefined && (typeof Price !== 'number' || Price <= 0)) {
          res.status(400).json({ error: 'Price must be a positive number.' });
          return;
        }
        if (Cost_Price !== undefined && (typeof Cost_Price !== 'number' || Cost_Price <= 0)) {
          res.status(400).json({ error: 'Cost price must be a positive number.' });
          return;
        }
        if (Quantity !== undefined && (typeof Quantity !== 'number' || Quantity < 0)) {
          res.status(400).json({ error: 'Quantity cannot be negative.' });
          return;
        }
        const updated = db.updateFurniture(id, req.body);
        res.json({ item: updated });
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  app.delete(
    '/api/furniture/:id',
    requireAuth,
    requireRoles('Admin', 'Shop Owner', 'Inventory Manager'),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        const id = Number(req.params.id);
        db.deleteFurniture(id);
        res.json({ ok: true });
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  // --- INVENTORY MODULE ---
  app.get('/api/inventory', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    res.json({ items: db.listInventory() });
  });

  app.patch(
    '/api/inventory/:furnitureId',
    requireAuth,
    requireRoles('Admin', 'Shop Owner', 'Inventory Manager'),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        const furnitureId = Number(req.params.furnitureId);
        const updated = db.adjustInventory(furnitureId, req.body ?? {});
        res.json({ item: updated });
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  // --- CUSTOMER MODULE ---
  app.get('/api/customers', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    res.json({ customers: db.listCustomers() });
  });

  app.post(
    '/api/customers',
    requireAuth,
    requireRoles('Admin', 'Shop Owner', 'Sales Staff'),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        const { Name, Phone, Address, Email } = req.body ?? {};
        if (!Name || !Phone || !Address) {
          res.status(400).json({ error: 'Customer name, phone number, and address are required.' });
          return;
        }
        const created = db.createCustomer({ Name, Phone, Address, Email });
        res.status(201).json({ customer: created });
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  app.put(
    '/api/customers/:id',
    requireAuth,
    requireRoles('Admin', 'Shop Owner', 'Sales Staff'),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        const id = Number(req.params.id);
        const updated = db.updateCustomer(id, req.body ?? {});
        res.json({ customer: updated });
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  app.delete(
    '/api/customers/:id',
    requireAuth,
    requireRoles('Admin', 'Shop Owner'),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        const id = Number(req.params.id);
        db.deleteCustomer(id);
        res.json({ ok: true });
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  // --- ORDERS & BILLING MODULE ---
  app.get('/api/orders', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    res.json({ orders: db.listOrders() });
  });

  app.post(
    '/api/orders',
    requireAuth,
    requireRoles('Admin', 'Shop Owner', 'Sales Staff'),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        const { Customer_ID, Items, Payment_Method } = req.body ?? {};
        const result = db.placeOrder({
          Customer_ID: Number(Customer_ID),
          Items: Array.isArray(Items) ? Items : [],
          Payment_Method: Payment_Method || 'Card',
          Created_By: req.user?.Full_Name || 'Staff',
        });
        res.status(201).json(result);
      } catch (err) {
        const error = err as Error & { statusCode?: number };
        res.status(error.statusCode || 400).json({ error: error.message });
      }
    }
  );

  app.get('/api/bills', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    res.json({ bills: db.listBills() });
  });

  // --- USER MANAGEMENT & BACKUP (Admin / Shop Owner) ---
  app.get(
    '/api/users',
    requireAuth,
    requireRoles('Admin', 'Shop Owner'),
    (_req: AuthenticatedRequest, res: Response) => {
      res.json({ users: db.listUsers() });
    }
  );

  app.post(
    '/api/users',
    requireAuth,
    requireRoles('Admin'),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        const { Username, Password, Full_Name, Role } = req.body ?? {};
        if (!Username || !Password || !Full_Name || !Role) {
          res.status(400).json({ error: 'Username, password, full name, and role are required.' });
          return;
        }
        const user = db.createUser({ Username, Password, Full_Name, Role });
        res.status(201).json({ user });
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  app.delete(
    '/api/users/:id',
    requireAuth,
    requireRoles('Admin'),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        const id = Number(req.params.id);
        db.deleteUser(id, req.user!.Admin_ID);
        res.json({ ok: true });
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  app.get(
    '/api/backup',
    requireAuth,
    requireRoles('Admin', 'Shop Owner'),
    (_req: AuthenticatedRequest, res: Response) => {
      const snapshot = db.exportBackup();
      res.setHeader('Content-Disposition', `attachment; filename="furniture-shop-backup-${new Date().toISOString().slice(0, 10)}.json"`);
      res.json(snapshot);
    }
  );

  app.post(
    '/api/backup/restore',
    requireAuth,
    requireRoles('Admin'),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        db.restoreBackup(req.body);
        res.json({ ok: true });
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
      }
    }
  );

  // --- VITE / STATIC FRONTEND ---
  const isProd = process.env.NODE_ENV === 'production';
  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProd || !fs.existsSync(distDir)) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Furniture Shop Management System running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
