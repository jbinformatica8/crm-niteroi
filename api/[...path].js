import crypto from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { promisify } from 'node:util';
import { supabase } from '../lib/supabase.js';

const scrypt = promisify(crypto.scrypt);
const SESSION_SECONDS = 8 * 60 * 60;
const COOKIE = 'crm_session';
const MAX_BODY = 15 * 1024 * 1024;

function send(res, status, body, headers = {}) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  res.end(JSON.stringify(body));
}
function sendCompressed(req, res, status, payload) {
  const json = Buffer.from(JSON.stringify(payload));
  if (/\bgzip\b/.test(req.headers['accept-encoding'] || '')) {
    const compressed = gzipSync(json);
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Encoding', 'gzip');
    res.setHeader('Vary', 'Accept-Encoding');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Length', compressed.length);
    return res.end(compressed);
  }
  return send(res, status, payload);
}
function clean(v, max = 3000) { return String(v ?? '').trim().slice(0, max); }
function id() { return crypto.randomUUID(); }
function cookieValue(req, name) {
  const raw = req.headers.cookie || '';
  const m = raw.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`));
  return m ? decodeURIComponent(m[1]) : '';
}
function setSessionCookie(res, token, maxAge = SESSION_SECONDS) {
  const secure = process.env.VERCEL || process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${COOKIE}=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secure}`);
}
function clearSessionCookie(res) { setSessionCookie(res, '', 0); }
async function body(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  const chunks = []; let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw Object.assign(new Error('Corpo da requisição excede o limite permitido.'), { status: 413 });
    chunks.push(chunk);
  }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw Object.assign(new Error('JSON inválido.'), { status: 400 }); }
}
function publicUser(u) {
  return { id: u.id, username: u.username, role: u.role, active: !!u.active,
    mustChangePassword: !!u.must_change_password, createdAt: u.created_at };
}
function mapClient(c) {
  const raw = c.raw_data && typeof c.raw_data === 'object' ? c.raw_data : {};
  return { ...raw, id: c.id, name: c.name || raw.name || '', phone: c.phone || raw.phone || '',
    email: c.email || raw.email || '', neighborhood: c.neighborhood || raw.neighborhood || '',
    address: c.address || raw.address || '', addressNumber: c.address_number || raw.addressNumber || '',
    cep: c.cep || raw.cep || '', institution: c.institution || raw.institution || '',
    createdAt: c.created_at || raw.createdAt || null, updatedAt: c.updated_at || raw.updatedAt || null,
    source: c.source || raw.source || '' };
}
function mapDemand(d) {
  const raw = d.raw_data && typeof d.raw_data === 'object' ? d.raw_data : {};
  return { ...raw, id: d.id, number: d.number || raw.number || '', clientId: d.client_id,
    category: d.category || '', description: d.description || '', location: d.location || '',
    locationNumber: d.location_number || '', neighborhood: d.neighborhood || '',
    department: d.department || '', requestingDepartment: d.requesting_department || '',
    protocol: d.protocol || '', colabTicket: d.colab_ticket || '', ecigaTicket: d.eciga_ticket || '',
    priority: d.priority || '', status: d.status || '', createdAt: d.created_at || null,
    updatedAt: d.updated_at || null, source: d.source || '' };
}
function mapEvent(e) {
  const raw = e.raw_data && typeof e.raw_data === 'object' ? e.raw_data : {};
  return { ...raw, id: e.id, type: e.type || '', demandId: e.demand_id || null,
    message: e.message || '', at: e.at || null };
}
async function paged(table, columns = '*', pageSize = 1000) {
  const all = [];
  for (let from = 0; ; from += pageSize) {
    const { data, error } = await supabase.from(table).select(columns).order(table === 'crm_events' ? 'at' : 'created_at', { ascending: false, nullsFirst: false }).range(from, from + pageSize - 1);
    if (error) throw error;
    all.push(...(data || []));
    if (!data || data.length < pageSize) break;
  }
  return all;
}
async function getSession(req) {
  const token = cookieValue(req, COOKIE);
  if (!token) return null;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const { data: session, error } = await supabase.from('crm_sessions').select('id,user_id,expires_at').eq('token_hash', tokenHash).gt('expires_at', new Date().toISOString()).maybeSingle();
  if (error) throw error;
  if (!session) return null;
  const { data: user, error: userError } = await supabase.from('crm_users').select('*').eq('id', session.user_id).eq('active', true).maybeSingle();
  if (userError) throw userError;
  if (!user) return null;
  return { token, tokenHash, session, user };
}
async function requireAuth(req, res) {
  const current = await getSession(req);
  if (!current) send(res, 401, { error: 'Sessão expirada. Entre novamente.' });
  return current;
}
async function requireAdmin(req, res) {
  const current = await requireAuth(req, res);
  if (!current) return null;
  if (current.user.role !== 'admin') { send(res, 403, { error: 'Apenas administradores podem executar esta operação.' }); return null; }
  return current;
}
async function createSession(userId, res) {
  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const expires = new Date(Date.now() + SESSION_SECONDS * 1000).toISOString();
  const { error } = await supabase.from('crm_sessions').insert({ user_id: userId, token_hash: tokenHash, expires_at: expires });
  if (error) throw error;
  setSessionCookie(res, token);
}
async function logEvent(type, demandId, message) {
  const { error } = await supabase.from('crm_events').insert({ id: id(), type, demand_id: demandId || null, message, at: new Date().toISOString(), raw_data: {} });
  if (error) console.error('Falha ao registrar evento:', error.message);
}
function phoneDigits(v) { return String(v || '').replace(/\D/g, ''); }
async function findClientByPhone(phone) {
  const digits = phoneDigits(phone);
  if (!digits) return null;
  const { data, error } = await supabase.from('crm_clients').select('*').eq('phone', phone).limit(1).maybeSingle();
  if (error) throw error;
  if (data) return data;
  // Compatibilidade com telefones já gravados em formatos diferentes.
  const rows = await paged('crm_clients');
  return rows.find(c => phoneDigits(c.phone) === digits) || null;
}
async function saveClient(input, source = 'Cadastro interno') {
  const now = new Date().toISOString();
  const client = { id: input.id || id(), name: clean(input.name, 140), phone: clean(input.phone, 40),
    email: clean(input.email, 160), neighborhood: clean(input.neighborhood, 100), address: clean(input.address, 220),
    address_number: clean(input.addressNumber, 30), cep: clean(input.cep, 12), institution: clean(input.institution, 180),
    source: input.source || source, created_at: input.createdAt || now, updated_at: now,
    raw_data: { ...input, id: input.id || undefined } };
  if (!client.name || !client.phone) throw Object.assign(new Error('Nome e telefone são obrigatórios.'), { status: 400 });
  const { data, error } = await supabase.from('crm_clients').insert(client).select('*').single();
  if (error) throw error;
  return mapClient(data);
}
async function updateClient(clientId, input) {
  const fields = { name: 140, phone: 40, email: 160, address: 220, addressNumber: 30, neighborhood: 100, cep: 12, institution: 180 };
  const patch = { updated_at: new Date().toISOString() };
  for (const [key, max] of Object.entries(fields)) if (input[key] !== undefined) {
    patch[key === 'addressNumber' ? 'address_number' : key] = clean(input[key], max);
  }
  if (patch.name !== undefined && !patch.name) throw Object.assign(new Error('Nome é obrigatório.'), { status: 400 });
  if (patch.phone !== undefined && !patch.phone) throw Object.assign(new Error('Telefone é obrigatório.'), { status: 400 });
  const { data: old, error: oldError } = await supabase.from('crm_clients').select('raw_data').eq('id', clientId).maybeSingle();
  if (oldError) throw oldError;
  if (!old) throw Object.assign(new Error('Cliente não encontrado.'), { status: 404 });
  patch.raw_data = { ...(old.raw_data || {}), ...input };
  const { data, error } = await supabase.from('crm_clients').update(patch).eq('id', clientId).select('*').single();
  if (error) throw error;
  return mapClient(data);
}
async function createDemand(input, source = 'Cadastro interno') {
  const { data: client, error: ce } = await supabase.from('crm_clients').select('id').eq('id', input.clientId).maybeSingle();
  if (ce) throw ce;
  if (!client) throw Object.assign(new Error('Selecione um cliente válido.'), { status: 400 });
  const category = clean(input.category, 100), description = clean(input.description, 3000);
  if (!category || !description) throw Object.assign(new Error('Categoria e descrição são obrigatórias.'), { status: 400 });
  const now = new Date().toISOString();
  const { count, error: countError } = await supabase.from('crm_demands').select('id', { count: 'exact', head: true });
  if (countError) throw countError;
  const d = { id: id(), number: `NIT-${new Date().getFullYear()}-${String((count || 0) + 1).padStart(5, '0')}`,
    client_id: client.id, category, description, location: clean(input.location, 220),
    location_number: clean(input.locationNumber, 30), neighborhood: clean(input.locationNeighborhood || input.neighborhood, 100),
    department: clean(input.department, 160) || 'A definir', requesting_department: clean(input.requestingDepartment, 160),
    protocol: clean(input.protocol, 100), colab_ticket: clean(input.colabTicket, 100), eciga_ticket: clean(input.ecigaTicket, 100),
    priority: clean(input.priority, 20) || 'Média', status: clean(input.status, 40) || 'Aberta',
    created_at: now, updated_at: now, source, raw_data: input };
  const { data, error } = await supabase.from('crm_demands').insert(d).select('*').single();
  if (error) throw error;
  await logEvent('Criação', d.id, source === 'Formulário público' ? 'Demanda recebida pelo formulário público.' : 'Demanda cadastrada por usuário interno.');
  return mapDemand(data);
}
async function updateDemand(demandId, input) {
  const fields = { category: 100, description: 3000, location: 220, locationNumber: 30, neighborhood: 100, department: 160, requestingDepartment: 160, colabTicket: 100, ecigaTicket: 100, protocol: 100, priority: 20, status: 40 };
  const patch = { updated_at: new Date().toISOString() };
  for (const [k, max] of Object.entries(fields)) if (input[k] !== undefined) patch[k === 'locationNumber' ? 'location_number' : k === 'requestingDepartment' ? 'requesting_department' : k === 'colabTicket' ? 'colab_ticket' : k === 'ecigaTicket' ? 'eciga_ticket' : k] = clean(input[k], max);
  if (input.clientId !== undefined) patch.client_id = input.clientId;
  const { data: old, error: oldError } = await supabase.from('crm_demands').select('*').eq('id', demandId).maybeSingle();
  if (oldError) throw oldError;
  if (!old) throw Object.assign(new Error('Demanda não encontrada.'), { status: 404 });
  patch.raw_data = { ...(old.raw_data || {}), ...input };
  const { data, error } = await supabase.from('crm_demands').update(patch).eq('id', demandId).select('*').single();
  if (error) throw error;
  await logEvent('Atualização', demandId, 'Demanda atualizada.');
  return mapDemand(data);
}

export default async function handler(req, res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  const pathname = new URL(req.url, 'https://crm.invalid').pathname;
  const route = pathname.replace(/^\/api\/?/, '').replace(/\/$/, '');
  const method = req.method || 'GET';
  try {
    if (method === 'POST' && route === 'login') {
      const b = await body(req);
      const { data: user, error } = await supabase.from('crm_users').select('*').eq('username', clean(b.username, 60)).maybeSingle();
      if (error) throw error;
      if (!user || !user.active) return send(res, 401, { error: 'Usuário ou senha incorretos.' });
      const derived = Buffer.from(await scrypt(String(b.password || ''), user.salt, 64)).toString('hex');
      const a = Buffer.from(derived), expected = Buffer.from(user.password_hash || '');
      if (a.length !== expected.length || !crypto.timingSafeEqual(a, expected)) return send(res, 401, { error: 'Usuário ou senha incorretos.' });
      await createSession(user.id, res);
      return send(res, 200, { ok: true, user: publicUser(user) });
    }
    if (method === 'POST' && route === 'logout') {
      const token = cookieValue(req, COOKIE);
      if (token) {
        const hash = crypto.createHash('sha256').update(token).digest('hex');
        const { error } = await supabase.from('crm_sessions').delete().eq('token_hash', hash);
        if (error) throw error;
      }
      clearSessionCookie(res); return send(res, 200, { ok: true });
    }
    if (method === 'GET' && route === 'health') {
      const { error } = await supabase.from('crm_clients').select('id', { head: true, count: 'exact' });
      if (error) throw error;
      return send(res, 200, { ok: true, database: 'connected' });
    }
    if (method === 'POST' && route === 'public-submission') {
      const b = await body(req);
      if (!clean(b.name, 140) || !clean(b.phone, 40) || !clean(b.category, 100) || !clean(b.description, 3000) || b.consent !== true)
        return send(res, 400, { error: 'Preencha nome, telefone, categoria, descrição e aceite o aviso de privacidade.' });
      let client = await findClientByPhone(clean(b.phone, 40));
      if (!client) {
        client = await saveClient({ name: b.name, phone: b.phone, email: b.email, neighborhood: b.neighborhood,
          address: b.address, addressNumber: b.addressNumber, cep: b.cep, institution: b.institution, source: 'Formulário público' }, 'Formulário público');
      } else {
        const update = {};
        for (const k of ['email', 'neighborhood', 'address', 'addressNumber', 'cep', 'institution']) if (!client[k] && b[k]) update[k] = b[k];
        if (Object.keys(update).length) client = await updateClient(client.id, update);
      }
      const demand = await createDemand({ clientId: client.id, category: b.category, description: b.description,
        location: b.location, locationNumber: b.locationNumber, locationNeighborhood: b.demandNeighborhood || b.neighborhood,
        department: b.requestingDepartment || 'A definir', requestingDepartment: b.requestingDepartment,
        colabTicket: b.colabTicket, ecigaTicket: b.ecigaTicket }, 'Formulário público');
      return send(res, 201, { ok: true, number: demand.number });
    }

    if (route === 'me' && method === 'GET') {
      const current = await requireAuth(req, res); if (!current) return;
      return send(res, 200, { user: publicUser(current.user) });
    }
    if (route === 'change-password' && method === 'POST') {
      const current = await requireAuth(req, res); if (!current) return;
      const b = await body(req);
      const oldHash = Buffer.from(await scrypt(String(b.currentPassword || ''), current.user.salt, 64)).toString('hex');
      const oldBuf = Buffer.from(oldHash), stored = Buffer.from(current.user.password_hash || '');
      if (oldBuf.length !== stored.length || !crypto.timingSafeEqual(oldBuf, stored)) return send(res, 400, { error: 'Senha atual incorreta.' });
      if (typeof b.newPassword !== 'string' || b.newPassword.length < 6 || b.newPassword.length > 200) return send(res, 400, { error: 'A nova senha deve ter entre 6 e 200 caracteres.' });
      if (b.newPassword !== b.confirmPassword) return send(res, 400, { error: 'A confirmação da senha não confere.' });
      const salt = crypto.randomBytes(16).toString('hex');
      const hash = Buffer.from(await scrypt(b.newPassword, salt, 64)).toString('hex');
      const { data: updated, error } = await supabase.from('crm_users').update({ salt, password_hash: hash, must_change_password: false }).eq('id', current.user.id).select('*').single();
      if (error) throw error;
      await supabase.from('crm_sessions').delete().eq('user_id', current.user.id);
      await createSession(current.user.id, res);
      return send(res, 200, { ok: true, user: publicUser(updated) });
    }

    const current = await requireAuth(req, res); if (!current) return;
    if (route === 'data' && method === 'GET') {
      const [clients, demands, events] = await Promise.all([paged('crm_clients'), paged('crm_demands'), paged('crm_events')]);
      return sendCompressed(req, res, 200, { clients: clients.map(mapClient), demands: demands.map(mapDemand), events: events.map(mapEvent) });
    }
    if (route === 'clients' && method === 'POST') {
      const b = await body(req); const existing = await findClientByPhone(b.phone);
      if (existing) return send(res, 409, { error: 'Já existe cliente com este telefone.' });
      const c = await saveClient(b); return send(res, 201, c);
    }
    if (route.startsWith('clients/') && method === 'PATCH') {
      const c = await updateClient(route.split('/')[1], await body(req)); return send(res, 200, c);
    }
    if (route === 'demands' && method === 'POST') return send(res, 201, await createDemand(await body(req)));
    // Atualização via /api/demands?id=UUID: evita falha 404 de rotas dinâmicas no deploy.
    if (route === 'demands' && method === 'PATCH') {
      const demandId = clean(new URL(req.url, 'https://crm.invalid').searchParams.get('id'), 100);
      if (!demandId) return send(res, 400, { error: 'Identificador da demanda não informado.' });
      return send(res, 200, await updateDemand(demandId, await body(req)));
    }
    if (route.startsWith('demands/') && method === 'PATCH') return send(res, 200, await updateDemand(route.split('/')[1], await body(req)));

    if (route === 'events' && method === 'POST') {
      const b = await body(req), title = clean(b.title, 180), eventDate = clean(b.eventDate, 10), eventTime = clean(b.eventTime, 5);
      if (!title || !/^\\d{4}-\\d{2}-\\d{2}$/.test(eventDate)) return send(res, 400, { error: 'Informe o nome e uma data válida para o evento.' });
      if (eventTime && !/^([01]\\d|2[0-3]):[0-5]\\d$/.test(eventTime)) return send(res, 400, { error: 'Informe um horário válido.' });
      const at = new Date(`${eventDate}T${eventTime || '00:00'}:00-03:00`).toISOString();
      const raw_data = { kind: 'calendar_event', title, eventDate, eventTime, location: clean(b.location, 220) };
      const { data, error } = await supabase.from('crm_events').insert({ id: id(), type: title, demand_id: null, message: clean(b.message, 3000), at, raw_data }).select('*').single();
      if (error) throw error;
      return send(res, 201, mapEvent(data));
    }
    if (route === 'events' && method === 'PATCH') {
      const eventId = clean(new URL(req.url, 'https://crm.invalid').searchParams.get('id'), 100);
      if (!eventId) return send(res, 400, { error: 'Identificador do evento não informado.' });
      const { data: old, error: oldError } = await supabase.from('crm_events').select('*').eq('id', eventId).maybeSingle();
      if (oldError) throw oldError;
      if (!old || old.raw_data?.kind !== 'calendar_event') return send(res, 404, { error: 'Evento não encontrado.' });
      const b = await body(req), title = clean(b.title, 180), eventDate = clean(b.eventDate, 10), eventTime = clean(b.eventTime, 5);
      if (!title || !/^\\d{4}-\\d{2}-\\d{2}$/.test(eventDate)) return send(res, 400, { error: 'Informe o nome e uma data válida para o evento.' });
      if (eventTime && !/^([01]\\d|2[0-3]):[0-5]\\d$/.test(eventTime)) return send(res, 400, { error: 'Informe um horário válido.' });
      const at = new Date(`${eventDate}T${eventTime || '00:00'}:00-03:00`).toISOString();
      const raw_data = { ...(old.raw_data || {}), kind: 'calendar_event', title, eventDate, eventTime, location: clean(b.location, 220) };
      const { data, error } = await supabase.from('crm_events').update({ type: title, message: clean(b.message, 3000), at, raw_data }).eq('id', eventId).select('*').single();
      if (error) throw error;
      return send(res, 200, mapEvent(data));
    }
    if (route === 'events' && method === 'DELETE') {
      const eventId = clean(new URL(req.url, 'https://crm.invalid').searchParams.get('id'), 100);
      if (!eventId) return send(res, 400, { error: 'Identificador do evento não informado.' });
      const { data: old, error: oldError } = await supabase.from('crm_events').select('id,raw_data').eq('id', eventId).maybeSingle();
      if (oldError) throw oldError;
      if (!old || old.raw_data?.kind !== 'calendar_event') return send(res, 404, { error: 'Evento não encontrado.' });
      const { error } = await supabase.from('crm_events').delete().eq('id', eventId);
      if (error) throw error;
      return send(res, 200, { ok: true });
    }

    if (route === 'users' || route.startsWith('users/')) {
      const admin = await requireAdmin(req, res); if (!admin) return;
      if (route === 'users' && method === 'GET') {
        const { data, error } = await supabase.from('crm_users').select('*').order('created_at', { ascending: true });
        if (error) throw error; return send(res, 200, { users: (data || []).map(publicUser) });
      }
      if (route === 'users' && method === 'POST') {
        const b = await body(req), username = clean(b.username, 60), password = String(b.password || ''), role = b.role === 'admin' ? 'admin' : 'operator';
        if (!/^[A-Za-z0-9._-]{3,60}$/.test(username)) return send(res, 400, { error: 'Usuário inválido.' });
        if (password.length < 6 || password.length > 200) return send(res, 400, { error: 'A senha deve ter pelo menos 6 caracteres.' });
        const salt = crypto.randomBytes(16).toString('hex'), password_hash = Buffer.from(await scrypt(password, salt, 64)).toString('hex');
        const { data, error } = await supabase.from('crm_users').insert({ id: id(), username, role, active: true, salt, password_hash, must_change_password: true, created_at: new Date().toISOString() }).select('*').single();
        if (error?.code === '23505') return send(res, 409, { error: 'Já existe um usuário com esse nome.' });
        if (error) throw error; return send(res, 201, { ok: true, user: publicUser(data) });
      }
      const [, uid] = route.split('/');
      if (!uid) return send(res, 404, { error: 'Rota não encontrada.' });
      const { data: target, error: te } = await supabase.from('crm_users').select('*').eq('id', uid).maybeSingle();
      if (te) throw te; if (!target) return send(res, 404, { error: 'Usuário não encontrado.' });
      if (method === 'DELETE') {
        if (target.id === admin.user.id) return send(res, 400, { error: 'Você não pode excluir sua própria conta.' });
        if (target.role === 'admin' && target.active) {
          const { count, error } = await supabase.from('crm_users').select('id', { count: 'exact', head: true }).eq('role', 'admin').eq('active', true);
          if (error) throw error; if ((count || 0) <= 1) return send(res, 400, { error: 'Não é possível excluir o último administrador ativo.' });
        }
        const { error } = await supabase.from('crm_users').delete().eq('id', uid); if (error) throw error;
        return send(res, 200, { ok: true });
      }
      if (method === 'PATCH') {
        const b = await body(req), patch = {};
        if (b.active !== undefined) {
          if (typeof b.active !== 'boolean' || (target.id === admin.user.id && !b.active)) return send(res, 400, { error: 'Estado de ativação inválido.' });
          patch.active = b.active;
        }
        if (b.role !== undefined) {
          if (!['admin', 'operator'].includes(b.role) || (target.id === admin.user.id && b.role !== 'admin')) return send(res, 400, { error: 'Perfil inválido.' });
          if (target.role === 'admin' && b.role !== 'admin' && target.active) {
            const { count, error } = await supabase.from('crm_users').select('id', { count: 'exact', head: true }).eq('role', 'admin').eq('active', true);
            if (error) throw error; if ((count || 0) <= 1) return send(res, 400, { error: 'Mantenha pelo menos um administrador ativo.' });
          }
          patch.role = b.role;
        }
        if (b.password !== undefined) {
          if (String(b.password).length < 6 || String(b.password).length > 200) return send(res, 400, { error: 'A senha deve ter pelo menos 6 caracteres.' });
          patch.salt = crypto.randomBytes(16).toString('hex');
          patch.password_hash = Buffer.from(await scrypt(String(b.password), patch.salt, 64)).toString('hex');
          patch.must_change_password = true;
        }
        const { data, error } = await supabase.from('crm_users').update(patch).eq('id', uid).select('*').single();
        if (error) throw error;
        if (patch.active === false || patch.password) await supabase.from('crm_sessions').delete().eq('user_id', uid);
        return send(res, 200, { ok: true, user: publicUser(data) });
      }
    }

    if (route === 'import' && method === 'POST') {
      const b = await body(req), rows = Array.isArray(b.rows) ? b.rows : [];
      if (!rows.length) return send(res, 400, { error: 'A planilha não contém linhas para importar.' });
      if (rows.length > 5000) return send(res, 400, { error: 'Limite de 5.000 linhas por importação.' });
      const norm = v => String(v ?? '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]/g, '');
      const pick = (r, names) => { for (const n of names) { const v = r[norm(n)]; if (v !== undefined && String(v).trim() !== '') return String(v).trim(); } return ''; };
      const existing = await paged('crm_clients');
      const phoneMap = new Map(existing.map(c => [phoneDigits(c.phone), c]));
      let clientsCreated = 0, demandsCreated = 0, skipped = 0; const errors = [];
      const clientInserts = [], demandInserts = [];
      for (let i = 0; i < rows.length; i++) {
        const r = {}; for (const [k, v] of Object.entries(rows[i] || {})) r[norm(k)] = v;
        const name = clean(pick(r, ['Nome', 'Nome do cliente', 'Cliente', 'Nome completo', 'Razao social']), 140);
        const phone = clean(pick(r, ['Telefone', 'Celular', 'WhatsApp', 'Telefone celular', 'Telefone/WhatsApp']), 40);
        if (!name || !phone) { skipped++; errors.push({ row: i + 2, message: 'Nome e telefone são obrigatórios.' }); continue; }
        const email = clean(pick(r, ['Email', 'E-mail']), 160), neighborhood = clean(pick(r, ['Bairro']), 100);
        const address = clean(pick(r, ['Endereco', 'Endereço']), 220), addressNumber = clean(pick(r, ['Numero do endereco', 'Número do endereço', 'Nº do endereço', 'Nº', 'Numero']), 30);
        const cep = clean(pick(r, ['CEP']), 12), institution = clean(pick(r, ['Instituicao ou Organizacao Social', 'Instituição ou Organização Social', 'Instituicao', 'Organizacao Social']), 180);
        let c = phoneMap.get(phoneDigits(phone));
        if (!c) {
          c = { id: id(), name, phone, email, neighborhood, address, address_number: addressNumber, cep, institution,
            created_at: new Date().toISOString(), updated_at: new Date().toISOString(), source: 'Importação CSV', raw_data: { name, phone, email, neighborhood, address, addressNumber, cep, institution } };
          clientInserts.push(c); phoneMap.set(phoneDigits(phone), c); clientsCreated++;
        }
        const category = clean(pick(r, ['Categoria da demanda', 'Categoria', 'Assunto', 'Assunto da solicitação']), 100);
        const description = clean(pick(r, ['Descricao da demanda', 'Descricao', 'Descrição', 'Demanda', 'Solicitacao', 'Solicitação', 'Descreva sua solicitação']), 3000);
        if (category && description) {
          const now = new Date().toISOString();
          demandInserts.push({ id: id(), number: `NIT-${new Date().getFullYear()}-${String(Date.now() + demandInserts.length).slice(-5)}`,
            client_id: c.id, category, description, location: clean(pick(r, ['Local da ocorrência', 'Local', 'Endereco da ocorrencia']), 220),
            location_number: clean(pick(r, ['Numero do local', 'Número do local', 'Numero da ocorrencia']), 30),
            neighborhood: clean(pick(r, ['Bairro da ocorrencia', 'Bairro da demanda']), 100) || neighborhood,
            department: clean(pick(r, ['Secretaria responsável', 'Orgao', 'Órgão', 'Secretaria']), 160) || 'A definir',
            requesting_department: clean(pick(r, ['Orgao ou Departamento Solicitante', 'Órgão ou Departamento Solicitante']), 160),
            colab_ticket: clean(pick(r, ['Chamado COLAB N.', 'Chamado COLAB', 'COLAB']), 100),
            eciga_ticket: clean(pick(r, ['Chamado eCiga', 'eCiga']), 100), protocol: clean(pick(r, ['Protocolo oficial', 'Protocolo']), 100),
            priority: clean(pick(r, ['Prioridade']), 20) || 'Média', status: clean(pick(r, ['Status', 'Situacao', 'Situação']), 40) || 'Aberta',
            created_at: now, updated_at: now, source: 'Importação CSV', raw_data: r });
          demandsCreated++;
        }
      }
      for (let i = 0; i < clientInserts.length; i += 400) {
        const { error } = await supabase.from('crm_clients').insert(clientInserts.slice(i, i + 400)); if (error) throw error;
      }
      for (let i = 0; i < demandInserts.length; i += 400) {
        const { error } = await supabase.from('crm_demands').insert(demandInserts.slice(i, i + 400)); if (error) throw error;
      }
      return send(res, 200, { ok: true, clientsCreated, demandsCreated, skipped, errors: errors.slice(0, 30) });
    }
    if (route === 'backups' && method === 'GET') return send(res, 200, { backups: [], retentionDays: 30, note: 'No Vercel, utilize os backups do projeto Supabase e exportações JSON.' });
    if (route === 'backups' && method === 'POST') return send(res, 501, { error: 'Backup manual deve ser feito pelo Supabase (Database → Backups) ou por exportação SQL. Não há armazenamento de arquivos persistente na Vercel.' });
    if (route === 'backups/download' && method === 'GET') {
      const [clients, demands, events] = await Promise.all([paged('crm_clients'), paged('crm_demands'), paged('crm_events')]);
      const snapshot = { exportedAt: new Date().toISOString(), clients: clients.map(mapClient), demands: demands.map(mapDemand), events: events.map(mapEvent) };
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="crm-niteroi-backup-${new Date().toISOString().slice(0, 10)}.json"`);
      res.setHeader('Cache-Control', 'no-store'); return res.end(JSON.stringify(snapshot));
    }
    if (route === 'backups/restore' && method === 'POST') return send(res, 501, { error: 'Restauração automática ainda não está habilitada. Preserve o backup e faça a restauração após validação técnica.' });
    return send(res, 404, { error: 'Rota não encontrada.' });
  } catch (error) {
    console.error('CRM API error:', method, route, error?.message || error);
    return send(res, error.status || (error.code === '23505' ? 409 : 500), { error: error.message || 'Erro interno ao processar solicitação.' });
  }
}
