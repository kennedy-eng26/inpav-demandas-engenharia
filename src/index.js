// =====================================================
// ENGENHARIA INPAV | GESTÃO DE PROJETOS
// Worker + integração D1 + inicialização do administrador
// =====================================================

const ITERATIONS = 100000;

function toBase64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const hash = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: ITERATIONS,
      hash: "SHA-256"
    },
    key,
    256
  );

  return `pbkdf2_sha256$${ITERATIONS}$${toBase64(salt)}$${toBase64(hash)}`;
}

async function verifyPassword(password, storedHash) {
  try {
    const parts = storedHash.split("$");

    if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") {
      return false;
    }

    const iterations = Number(parts[1]);

    if (!Number.isInteger(iterations) || iterations < 1 || iterations > 1000000) {
      return false;
    }

    const salt = Uint8Array.from(
      atob(parts[2]),
      char => char.charCodeAt(0)
    );

    const originalHash = Uint8Array.from(
      atob(parts[3]),
      char => char.charCodeAt(0)
    );

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const calculatedHash = new Uint8Array(
      await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          salt,
          iterations,
          hash: "SHA-256"
        },
        key,
        256
      )
    );

    if (calculatedHash.length !== originalHash.length) {
      return false;
    }

    let difference = 0;

    for (let i = 0; i < calculatedHash.length; i++) {
      difference |= calculatedHash[i] ^ originalHash[i];
    }

    return difference === 0;

  } catch (error) {
    return false;
  }
}

function generateSessionToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));

  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

async function hashSessionToken(token) {
  const data = new TextEncoder().encode(token);

  const hash = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(hash))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function createSession(env, userId) {
  const token = generateSessionToken();
  const tokenHash = await hashSessionToken(token);

  const id = crypto.randomUUID();
  const createdAt = new Date();
  const expiresAt = new Date(
    createdAt.getTime() + 7 * 24 * 60 * 60 * 1000
  );

  await env.DB.prepare(`
    INSERT INTO user_sessions (
      id,
      user_id,
      token_hash,
      expires_at,
      created_at,
      last_used_at
    )
    VALUES (?, ?, ?, ?, ?, ?)
  `).bind(
    id,
    userId,
    tokenHash,
    expiresAt.toISOString(),
    createdAt.toISOString(),
    createdAt.toISOString()
  ).run();

  return {
    token,
    expiresAt: expiresAt.toISOString()
  };
}

async function getAuthenticatedUser(request, env) {
  try {
    const cookieHeader = request.headers.get("Cookie") || "";

    const sessionCookie = cookieHeader
      .split(";")
      .map(cookie => cookie.trim())
      .find(cookie => cookie.startsWith("inpav_session="));

    if (!sessionCookie) return null;

    const token = sessionCookie.substring("inpav_session=".length);

    if (!token) return null;

    const tokenHash = await hashSessionToken(token);

    const session = await env.DB.prepare(`
      SELECT
        user_sessions.id AS session_id,
        users.id,
        users.full_name,
        users.email,
        users.job_title,
        users.role,
        users.can_create_work,
        users.is_active
      FROM user_sessions
      INNER JOIN users ON users.id = user_sessions.user_id
      WHERE user_sessions.token_hash = ?
        AND user_sessions.revoked_at IS NULL
        AND user_sessions.expires_at > ?
        AND users.is_active = 1
      LIMIT 1
    `).bind(tokenHash, new Date().toISOString()).first();

    if (!session) return null;

    await env.DB.prepare(`
      UPDATE user_sessions
      SET last_used_at = ?
      WHERE id = ?
    `).bind(
      new Date().toISOString(),
      session.session_id
    ).run();

    return session;

  } catch (error) {
    console.error("Erro ao validar sessão:", error);
    return null;
  }
}



async function verifySecret(received, expected) {
  const encoder = new TextEncoder();

  const receivedHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(received))
  );

  const expectedHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(expected))
  );

  let difference = 0;

  for (let i = 0; i < receivedHash.length; i++) {
    difference |= receivedHash[i] ^ expectedHash[i];
  }

  return difference === 0;
}

function setupPage() {
  const html = `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Configuração inicial | Engenharia INPAV</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 30px 16px;
      font-family: Arial, sans-serif;
      background: #F2F2F2;
      color: #333;
    }
    .container {
      max-width: 480px;
      margin: 40px auto;
      padding: 30px;
      background: #FFFFFF;
      border-radius: 12px;
      box-shadow: 0 4px 20px rgba(0,0,0,.08);
    }
    h1 { color: #3C5394; font-size: 23px; }
    p { line-height: 1.5; color: #555; }
    label {
      display: block;
      margin-top: 17px;
      font-weight: bold;
      font-size: 14px;
    }
    input {
      width: 100%;
      padding: 12px;
      margin-top: 7px;
      border: 1px solid #ccc;
      border-radius: 6px;
      font-size: 15px;
    }
    button {
      width: 100%;
      margin-top: 24px;
      padding: 14px;
      border: 0;
      border-radius: 6px;
      background: #3C5394;
      color: white;
      font-size: 16px;
      font-weight: bold;
      cursor: pointer;
    }
    button:disabled { opacity: .6; cursor: wait; }
    #message { margin-top: 18px; font-weight: bold; }
    .note { font-size: 13px; color: #777; }
  </style>
</head>
<body>
  <main class="container">
    <h1>Engenharia INPAV</h1>
    <p>Configuração do primeiro administrador da plataforma.</p>

    <form id="setupForm">
      <label>Nome completo</label>
      <input name="full_name" required maxlength="120"
        autocomplete="name">

      <label>E-mail de acesso</label>
      <input name="email" type="email" required maxlength="254"
        autocomplete="email">

      <label>Senha</label>
      <input name="password" type="password" required
        minlength="14" maxlength="128" autocomplete="new-password">

      <label>Chave de inicialização</label>
      <input name="secret" type="password" required
        autocomplete="off">

      <p class="note">
        A senha deve ter pelo menos 14 caracteres.
        A chave é aquela cadastrada na Cloudflare.
      </p>

      <button id="submitButton" type="submit">
        Criar primeiro administrador
      </button>
    </form>

    <div id="message" role="status"></div>
  </main>

  <script>
    const form = document.getElementById("setupForm");
    const button = document.getElementById("submitButton");
    const message = document.getElementById("message");

    form.addEventListener("submit", async function(event) {
      event.preventDefault();

      const data = Object.fromEntries(new FormData(form).entries());

      button.disabled = true;
      message.textContent = "Processando cadastro...";

      try {
        const response = await fetch("/api/bootstrap", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + data.secret
          },
          body: JSON.stringify({
            full_name: data.full_name,
            email: data.email,
            password: data.password
          })
        });

        const result = await response.json();

        if (!response.ok) {
          throw new Error(result.erro || "Não foi possível concluir o cadastro.");
        }

        message.textContent =
          "Administrador criado com sucesso! Você já pode fechar esta página.";

        form.reset();

      } catch (error) {
        message.textContent = error.message;
      } finally {
        button.disabled = false;
      }
    });
  </script>
</body>
</html>`;

  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=UTF-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy":
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; base-uri 'none'"
    }
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    
    
    // Login do usuário
    if (
      url.pathname === "/api/login" &&
      request.method === "POST"
    ) {
      try {
        const body = await request.json();

        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (!email || !password || password.length > 256) {
          return Response.json(
            { erro: "E-mail ou senha inválidos." },
            { status: 400 }
          );
        }

        const user = await env.DB.prepare(`
          SELECT
            id,
            full_name,
            email,
            job_title,
            password_hash,
            role,
            can_create_work,
            is_active
          FROM users
          WHERE email = ?
          LIMIT 1
        `).bind(email).first();

        if (
          !user ||
          user.is_active !== 1 ||
          !(await verifyPassword(password, user.password_hash))
        ) {
          return Response.json(
            { erro: "E-mail ou senha inválidos." },
            { status: 401 }
          );
        }

        const session = await createSession(env, user.id);

        return Response.json(
          {
            sucesso: true,
            usuario: {
              id: user.id,
              nome: user.full_name,
              email: user.email,
              cargo: user.job_title || null,
              perfil: user.role,
              pode_criar_demanda: user.can_create_work === 1
            }
          },
          {
            headers: {
              "Set-Cookie":
                `inpav_session=${session.token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
            }
          }
        );

      } catch (error) {
        console.error("Erro no login:", error);

        return Response.json(
          { erro: "Não foi possível realizar o login." },
          { status: 500 }
        );
      }
    }
    
    // Consultar usuário autenticado
    if (
      url.pathname === "/api/me" &&
      request.method === "GET"
    ) {
      const user = await getAuthenticatedUser(request, env);

      if (!user) {
        return Response.json(
          { erro: "Sessão não autenticada ou expirada." },
          {
            status: 401,
            headers: {
              "Set-Cookie": "inpav_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
            }
          }
        );
      }

      return Response.json({
        autenticado: true,
        usuario: {
          id: user.id,
          nome: user.full_name,
          email: user.email,
          cargo: user.job_title,
          perfil: user.role,
          pode_criar_demanda: user.can_create_work === 1
        }
      });
    }

    // Encerrar sessão do usuário
    if (
      url.pathname === "/api/logout" &&
      request.method === "POST"
    ) {
      try {
        const cookieHeader = request.headers.get("Cookie") || "";

        const sessionCookie = cookieHeader
          .split(";")
          .map(cookie => cookie.trim())
          .find(cookie => cookie.startsWith("inpav_session="));

        if (sessionCookie) {
          const token = sessionCookie.substring("inpav_session=".length);
          const tokenHash = await hashSessionToken(token);

          await env.DB.prepare(`
            UPDATE user_sessions
            SET revoked_at = ?
            WHERE token_hash = ?
              AND revoked_at IS NULL
          `).bind(
            new Date().toISOString(),
            tokenHash
          ).run();
        }

        return Response.json(
          { sucesso: true, mensagem: "Sessão encerrada." },
          {
            headers: {
              "Set-Cookie": "inpav_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
            }
          }
        );

      } catch (error) {
        console.error("Erro no logout:", error);

        return Response.json(
          { erro: "Não foi possível encerrar a sessão." },
          { status: 500 }
        );
      }
    }



    // Bloquear acesso à configuração inicial
if (url.pathname === "/setup-admin") {
  return new Response("Página não encontrada.", {
    status: 404
  });
}

    // Cadastro protegido do primeiro administrador
    if (url.pathname === "/api/bootstrap" && request.method === "POST") {
      try {
        if (!env.BOOTSTRAP_SECRET) {
          return Response.json(
            { erro: "Configuração de inicialização indisponível." },
            { status: 503 }
          );
        }

        const authorization = request.headers.get("Authorization") || "";
        const receivedSecret = authorization.startsWith("Bearer ")
          ? authorization.slice(7)
          : "";

        const authorized = await verifySecret(
          receivedSecret,
          env.BOOTSTRAP_SECRET
        );

        if (!authorized) {
          return Response.json(
            { erro: "Chave de inicialização inválida." },
            { status: 401 }
          );
        }

        const existingAdmin = await env.DB.prepare(
          "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
        ).first();

        if (existingAdmin) {
          return Response.json(
            { erro: "A inicialização já foi realizada. Já existe um administrador." },
            { status: 409 }
          );
        }

        const body = await request.json();

        const fullName = String(body.full_name || "").trim();
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (
          fullName.length < 3 ||
          fullName.length > 120 ||
          !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
          email.length > 254 ||
          password.length < 14 ||
          password.length > 128
        ) {
          return Response.json(
            { erro: "Confira o nome, o e-mail e a senha. A senha deve ter pelo menos 14 caracteres." },
            { status: 400 }
          );
        }

        const existingUser = await env.DB.prepare(
          "SELECT id FROM users WHERE email = ? LIMIT 1"
        ).bind(email).first();

        if (existingUser) {
          return Response.json(
            { erro: "Este e-mail já está cadastrado." },
            { status: 409 }
          );
        }

        const passwordHash = await hashPassword(password);
        const userId = crypto.randomUUID();

        // A condição NOT EXISTS impede uma segunda inicialização,
        // inclusive se duas requisições chegarem simultaneamente.
        const result = await env.DB.prepare(`
          INSERT INTO users (
            id,
            full_name,
            email,
            password_hash,
            job_title,
            role,
            can_create_work,
            is_active
          )
          SELECT ?, ?, ?, ?, 'Administrador', 'admin', 1, 1
          WHERE NOT EXISTS (
            SELECT 1 FROM users WHERE role = 'admin'
          )
        `).bind(
          userId,
          fullName,
          email,
          passwordHash
        ).run();

        if (!result.meta || result.meta.changes !== 1) {
          return Response.json(
            { erro: "A inicialização já foi realizada ou não pôde ser concluída." },
            { status: 409 }
          );
        }

        return Response.json({
          sucesso: true,
          mensagem: "Primeiro administrador criado com sucesso.",
          usuario: {
            id: userId,
            nome: fullName,
            email,
            perfil: "admin"
          }
        }, { status: 201 });

           } catch (error) {
        console.error("ERRO NO BOOTSTRAP:", error);

        return Response.json(
          {
            erro: "Não foi possível concluir a inicialização. Tente novamente ou entre em contato com o suporte."
          },
          { status: 500 }
        );
      }
    }

        // Verificação interna da conexão com o banco D1
    if (url.pathname === "/api/health" && request.method === "GET") {
      const usuario = await getAuthenticatedUser(request, env);

      if (!usuario || usuario.role !== "admin") {
        return Response.json(
          { erro: "Acesso não autorizado." },
          { status: 403 }
        );
      }

      try {
        const result = await env.DB.prepare(`
          SELECT COUNT(*) AS total
          FROM sqlite_master
          WHERE type = 'table'
            AND name NOT LIKE 'sqlite_%'
            AND name NOT LIKE '_cf_%'
        `).first();

        return Response.json({
          sistema: "Engenharia INPAV | Gestão de Projetos",
          status: "online",
          banco_de_dados: "conectado",
          tabelas: result.total
        });

      } catch (error) {
        console.error("Erro na verificação do banco:", error);

        return Response.json({
          sistema: "Engenharia INPAV | Gestão de Projetos",
          status: "erro",
          banco_de_dados: "indisponível"
        }, { status: 503 });
      }
    }

    // LISTAR USUÁRIOS ATIVOS
    
// LISTAR E CADASTRAR EMPREENDIMENTOS
if (url.pathname === "/api/enterprises") {

    const usuario = await getAuthenticatedUser(request, env);

    if (!usuario) {
        return Response.json(
            { erro: "Não autorizado." },
            { status: 401 }
        );
    }

    // LISTAR EMPREENDIMENTOS ATIVOS
    if (request.method === "GET") {

        const resultado = await env.DB.prepare(`
            SELECT id, name, description, created_at
            FROM enterprises
            WHERE is_active = 1
            ORDER BY name
        `).all();

        return Response.json({
            empreendimentos: resultado.results || []
        });
    }

    // CADASTRAR EMPREENDIMENTO
    if (request.method === "POST") {

        if (
            usuario.role !== "admin" &&
            usuario.role !== "manager"
        ) {
            return Response.json(
                { erro: "Você não tem permissão para cadastrar empreendimentos." },
                { status: 403 }
            );
        }

        try {
            const dados = await request.json();

            const name = dados.name?.trim();
            const description = dados.description?.trim() || null;

            if (!name) {
                return Response.json(
                    { erro: "Informe o nome do empreendimento." },
                    { status: 400 }
                );
            }

            const existente = await env.DB.prepare(`
                SELECT id
                FROM enterprises
                WHERE name = ? COLLATE NOCASE
                AND is_active = 1
            `).bind(name).first();

            if (existente) {
                return Response.json(
                    { erro: "Já existe um empreendimento ativo com esse nome." },
                    { status: 409 }
                );
            }

            const id = crypto.randomUUID();

            await env.DB.prepare(`
                INSERT INTO enterprises (
                    id,
                    name,
                    description,
                    created_by
                ) VALUES (?, ?, ?, ?)
            `).bind(
                id,
                name,
                description,
                usuario.id
            ).run();

            return Response.json(
                {
                    mensagem: "Empreendimento cadastrado com sucesso.",
                    id
                },
                { status: 201 }
            );

        } catch (error) {
            console.error("ERRO AO CADASTRAR EMPREENDIMENTO:", error);

            return Response.json(
                { erro: "Não foi possível cadastrar o empreendimento." },
                { status: 500 }
            );
        }
    }

    return Response.json(
        { erro: "Método não permitido." },
        { status: 405 }
    );
}

if (url.pathname === "/api/users" && request.method === "GET") {
    const usuario = await getAuthenticatedUser(request, env);

    if (!usuario) {
        return Response.json(
            { erro: "Não autorizado." },
            { status: 401 }
        );
    }

    const resultado = await env.DB.prepare(`
        SELECT id, full_name, job_title
        FROM users
        WHERE is_active = 1
        ORDER BY full_name
    `).all();

    return Response.json({
        usuarios: resultado.results || []
    });
}


// LISTAR E CADASTRAR DEMANDAS
if (url.pathname === "/api/works") {

    const usuario = await getAuthenticatedUser(request, env);

    if (!usuario) {
        return Response.json(
            { erro: "Não autorizado." },
            { status: 401 }
        );
    }

    // LISTAR DEMANDAS
    if (request.method === "GET") {

        const resultado = await env.DB.prepare(`
            SELECT
                w.id,
                w.name,
                w.enterprise_id,
                e.name AS enterprise_name,
                w.service_type,
                w.description,
                w.responsible_user_id,
                u.full_name AS responsible_name,
                w.opened_at,
                w.due_date,
                w.completed_at,
                w.priority,
                w.status,
                w.created_at,
                w.updated_at
            FROM works w
            LEFT JOIN enterprises e
                ON e.id = w.enterprise_id
            LEFT JOIN users u
                ON u.id = w.responsible_user_id
            ORDER BY w.created_at DESC
        `).all();

        return Response.json({
            demandas: resultado.results || []
        });
    }

    // CADASTRAR DEMANDA
    if (request.method === "POST") {

        if (
            usuario.role !== "admin" &&
            usuario.role !== "manager" &&
            usuario.can_create_work !== 1
        ) {
            return Response.json(
                { erro: "Você não tem permissão para cadastrar demandas." },
                { status: 403 }
            );
        }

        try {
            const dados = await request.json();

            const enterpriseId = dados.enterprise_id?.trim();
            const serviceType = dados.service_type?.trim();
            const responsibleUserId = dados.responsible_user_id?.trim();
            const dueDate = dados.due_date?.trim();
            const description = dados.description?.trim() || null;

            const priority = dados.priority || "media";
            const status = dados.status || "aguardando";

            if (
                !enterpriseId ||
                !serviceType ||
                !responsibleUserId ||
                !dueDate
            ) {
                return Response.json(
                    { erro: "Preencha o empreendimento, a demanda, o responsável e o prazo." },
                    { status: 400 }
                );
            }

            const prioridadesValidas = [
                "baixa",
                "media",
                "alta",
                "urgente"
            ];

            const statusValidos = [
                "aguardando",
                "em_andamento",
                "em_revisao",
                "concluida",
                "suspensa"
            ];

            if (!prioridadesValidas.includes(priority)) {
                return Response.json(
                    { erro: "Prioridade inválida." },
                    { status: 400 }
                );
            }

            if (!statusValidos.includes(status)) {
                return Response.json(
                    { erro: "Situação inválida." },
                    { status: 400 }
                );
            }

            // VERIFICAR EMPREENDIMENTO
            const empreendimento = await env.DB.prepare(`
                SELECT id
                FROM enterprises
                WHERE id = ?
                AND is_active = 1
            `).bind(enterpriseId).first();

            if (!empreendimento) {
                return Response.json(
                    { erro: "Empreendimento não encontrado ou inativo." },
                    { status: 400 }
                );
            }

            // VERIFICAR RESPONSÁVEL
            const responsavel = await env.DB.prepare(`
                SELECT id
                FROM users
                WHERE id = ?
                AND is_active = 1
            `).bind(responsibleUserId).first();

            if (!responsavel) {
                return Response.json(
                    { erro: "Responsável não encontrado ou inativo." },
                    { status: 400 }
                );
            }

            const id = crypto.randomUUID();

            // O nome acompanha o tipo de serviço para manter compatibilidade.
            await env.DB.prepare(`
                INSERT INTO works (
                    id,
                    name,
                    enterprise_id,
                    service_type,
                    description,
                    responsible_user_id,
                    created_by,
                    due_date,
                    priority,
                    status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            `).bind(
                id,
                serviceType,
                enterpriseId,
                serviceType,
                description,
                responsibleUserId,
                usuario.id,
                dueDate,
                priority,
                status
            ).run();

            // REGISTRAR HISTÓRICO
            await env.DB.prepare(`
                INSERT INTO work_history (
                    id,
                    work_id,
                    changed_by_user_id,
                    action,
                    details
                ) VALUES (?, ?, ?, ?, ?)
            `).bind(
                crypto.randomUUID(),
                id,
                usuario.id,
                "criação",
                "Demanda cadastrada."
            ).run();

            return Response.json(
                {
                    mensagem: "Demanda cadastrada com sucesso.",
                    id
                },
                { status: 201 }
            );

        } catch (error) {
            console.error("ERRO AO CADASTRAR DEMANDA:", error);

            return Response.json(
                { erro: "Não foi possível cadastrar a demanda." },
                { status: 500 }
            );
        }
    }

    // EDITAR DEMANDA
    if (request.method === "PUT") {

        if (
            usuario.role !== "admin" &&
            usuario.role !== "manager"
        ) {
            return Response.json(
                { erro: "Você não tem permissão para editar demandas." },
                { status: 403 }
            );
        }

        try {
            const dados = await request.json();

            const id = dados.id?.trim();
            const enterpriseId = dados.enterprise_id?.trim();
            const serviceType = dados.service_type?.trim();
            const responsibleUserId = dados.responsible_user_id?.trim();
            const dueDate = dados.due_date?.trim();
            const description = dados.description?.trim() || null;
            const priority = dados.priority;
            const status = dados.status;

            if (
                !id ||
                !enterpriseId ||
                !serviceType ||
                !responsibleUserId ||
                !dueDate ||
                !priority ||
                !status
            ) {
                return Response.json(
                    { erro: "Preencha todos os campos obrigatórios." },
                    { status: 400 }
                );
            }

            const prioridadesValidas = [
                "baixa",
                "media",
                "alta",
                "urgente"
            ];

            const statusValidos = [
                "aguardando",
                "em_andamento",
                "em_revisao",
                "concluida",
                "suspensa"
            ];

            if (!prioridadesValidas.includes(priority)) {
                return Response.json(
                    { erro: "Prioridade inválida." },
                    { status: 400 }
                );
            }

            if (!statusValidos.includes(status)) {
                return Response.json(
                    { erro: "Situação inválida." },
                    { status: 400 }
                );
            }

            // BUSCAR DEMANDA ATUAL
            const demandaAtual = await env.DB.prepare(`
                SELECT *
                FROM works
                WHERE id = ?
            `).bind(id).first();

            if (!demandaAtual) {
                return Response.json(
                    { erro: "Demanda não encontrada." },
                    { status: 404 }
                );
            }

            // VERIFICAR EMPREENDIMENTO
            const empreendimento = await env.DB.prepare(`
                SELECT id
                FROM enterprises
                WHERE id = ?
                AND is_active = 1
            `).bind(enterpriseId).first();

            if (!empreendimento) {
                return Response.json(
                    { erro: "Empreendimento não encontrado ou inativo." },
                    { status: 400 }
                );
            }

            // VERIFICAR RESPONSÁVEL
            const responsavel = await env.DB.prepare(`
                SELECT id
                FROM users
                WHERE id = ?
                AND is_active = 1
            `).bind(responsibleUserId).first();

            if (!responsavel) {
                return Response.json(
                    { erro: "Responsável não encontrado ou inativo." },
                    { status: 400 }
                );
            }

            // ATUALIZAR DEMANDA
            await env.DB.prepare(`
                UPDATE works
                SET
                    name = ?,
                    enterprise_id = ?,
                    service_type = ?,
                    description = ?,
                    responsible_user_id = ?,
                    due_date = ?,
                    priority = ?,
                    status = ?,
                    completed_at = CASE
                        WHEN ? = 'concluida'
                        THEN COALESCE(completed_at, CURRENT_TIMESTAMP)
                        ELSE NULL
                    END,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            `).bind(
                serviceType,
                enterpriseId,
                serviceType,
                description,
                responsibleUserId,
                dueDate,
                priority,
                status,
                status,
                id
            ).run();

            // REGISTRAR ALTERAÇÕES NO HISTÓRICO
            const alteracoes = {
                empreendimento: {
                    anterior: demandaAtual.enterprise_id,
                    novo: enterpriseId
                },
                demanda: {
                    anterior: demandaAtual.service_type,
                    novo: serviceType
                },
                descricao: {
                    anterior: demandaAtual.description,
                    novo: description
                },
                responsavel: {
                    anterior: demandaAtual.responsible_user_id,
                    novo: responsibleUserId
                },
                prazo: {
                    anterior: demandaAtual.due_date,
                    novo: dueDate
                },
                prioridade: {
                    anterior: demandaAtual.priority,
                    novo: priority
                },
                situacao: {
                    anterior: demandaAtual.status,
                    novo: status
                }
            };

            await env.DB.prepare(`
                INSERT INTO work_history (
                    id,
                    work_id,
                    changed_by_user_id,
                    action,
                    details
                ) VALUES (?, ?, ?, ?, ?)
            `).bind(
                crypto.randomUUID(),
                id,
                usuario.id,
                "edição",
                JSON.stringify(alteracoes)
            ).run();

            return Response.json({
                mensagem: "Demanda atualizada com sucesso."
            });

        } catch (error) {
            console.error("ERRO AO EDITAR DEMANDA:", error);

            return Response.json(
                { erro: "Não foi possível editar a demanda." },
                { status: 500 }
            );
        }
    }

      // EXCLUIR DEMANDA DEFINITIVAMENTE
    if (request.method === "DELETE") {

        if (
            usuario.role !== "admin" &&
            usuario.role !== "manager"
        ) {
            return Response.json(
                { erro: "Você não tem permissão para excluir demandas." },
                { status: 403 }
            );
        }

        try {
            const dados = await request.json();
            const id = dados.id?.trim();

            if (!id) {
                return Response.json(
                    { erro: "ID da demanda não informado." },
                    { status: 400 }
                );
            }

            const demanda = await env.DB.prepare(`
                SELECT id
                FROM works
                WHERE id = ?
            `).bind(id).first();

            if (!demanda) {
                return Response.json(
                    { erro: "Demanda não encontrada." },
                    { status: 404 }
                );
            }

            // EXCLUIR SOMENTE O HISTÓRICO DA DEMANDA SELECIONADA
            await env.DB.batch([
                env.DB.prepare(`
                    DELETE FROM work_history
                    WHERE work_id = ?
                `).bind(id),

                // EXCLUIR SOMENTE A DEMANDA SELECIONADA
                env.DB.prepare(`
                    DELETE FROM works
                    WHERE id = ?
                `).bind(id)
            ]);

            return Response.json({
                mensagem: "Demanda excluída definitivamente."
            });

        } catch (error) {
            console.error("ERRO AO EXCLUIR DEMANDA:", error);

            return Response.json(
                { erro: "Não foi possível excluir a demanda." },
                { status: 500 }
            );
        }
    }

  
    return Response.json(
        { erro: "Método não permitido." },
        { status: 405 }
    );
}

    
    // REGISTRAR E LISTAR OBSERVAÇÕES DA DEMANDA
    if (url.pathname.startsWith("/api/works/") && url.pathname.endsWith("/observations")) {

        const usuario = await getAuthenticatedUser(request, env);

        if (!usuario) {
            return Response.json(
                { erro: "Não autorizado." },
                { status: 401 }
            );
        }

        const partes = url.pathname.split("/");
        const workId = partes[3];

        if (!workId) {
            return Response.json(
                { erro: "Demanda não informada." },
                { status: 400 }
            );
        }

        // BUSCAR DEMANDA
        const demanda = await env.DB.prepare(`
            SELECT id, responsible_user_id
            FROM works
            WHERE id = ?
        `).bind(workId).first();

        if (!demanda) {
            return Response.json(
                { erro: "Demanda não encontrada." },
                { status: 404 }
            );
        }

        // LISTAR OBSERVAÇÕES
        if (request.method === "GET") {

            const resultado = await env.DB.prepare(`
                SELECT
                    h.id,
                    h.details,
                    h.created_at,
                    u.full_name AS author_name
                FROM work_history h
                LEFT JOIN users u
                    ON u.id = h.changed_by_user_id
                WHERE h.work_id = ?
                AND h.action = 'observação'
                ORDER BY h.created_at ASC
            `).bind(workId).all();

            return Response.json({
                observacoes: resultado.results || []
            });
        }

        // REGISTRAR NOVA OBSERVAÇÃO
        if (request.method === "POST") {

            if (
                usuario.role !== "admin" &&
                usuario.role !== "manager" &&
                demanda.responsible_user_id !== usuario.id
            ) {
                return Response.json(
                    { erro: "Você não tem permissão para registrar observações nesta demanda." },
                    { status: 403 }
                );
            }

            try {
                const dados = await request.json();
                const observacao = dados.observacao?.trim();

                if (!observacao) {
                    return Response.json(
                        { erro: "Digite uma observação." },
                        { status: 400 }
                    );
                }

                if (observacao.length > 2000) {
                    return Response.json(
                        { erro: "A observação deve ter no máximo 2.000 caracteres." },
                        { status: 400 }
                    );
                }

                await env.DB.prepare(`
                    INSERT INTO work_history (
                        id,
                        work_id,
                        changed_by_user_id,
                        action,
                        details
                    ) VALUES (?, ?, ?, ?, ?)
                `).bind(
                    crypto.randomUUID(),
                    workId,
                    usuario.id,
                    "observação",
                    observacao
                ).run();

                return Response.json(
                    { mensagem: "Observação registrada com sucesso." },
                    { status: 201 }
                );

            } catch (error) {
                console.error("ERRO AO REGISTRAR OBSERVAÇÃO:", error);

                return Response.json(
                    { erro: "Não foi possível registrar a observação." },
                    { status: 500 }
                );
            }
        }

        return Response.json(
            { erro: "Método não permitido." },
            { status: 405 }
        );
    }

    
    // Demais rotas da API
if (url.pathname.startsWith("/api/")) {
  return Response.json(
    { erro: "Rota da API não encontrada." },
    { status: 404 }
  );
}

    
    // Permitir acesso à tela de login e à logo
    if (
      url.pathname === "/login.html" ||
      url.pathname === "/logo-inpav.webp"
    ) {
      return env.ASSETS.fetch(request);
    }

    // Proteger a Dashboard
    if (
      url.pathname === "/" ||
      url.pathname === "/index.html"
    ) {
      const usuario = await getAuthenticatedUser(request, env);

      if (!usuario) {
        return Response.redirect(
          new URL("/login.html", request.url),
          302
        );
      }

      return env.ASSETS.fetch(request);
    }

    // Entregar os demais arquivos públicos
    return env.ASSETS.fetch(request);

  }
};
