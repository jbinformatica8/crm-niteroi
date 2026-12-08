# CRM Niterói — versão Vercel + Supabase (fase 1)

Esta versão substitui o servidor Node/JSON local por uma função serverless na Vercel e mantém o banco de dados no Supabase. A interface original foi preservada como ponto de partida.

## Estado e limites desta entrega

- Login, logout, sessão persistida em `crm_sessions`.
- Consulta de clientes, demandas e eventos no Supabase (resposta JSON comprimida quando o navegador aceita gzip; listagem visual limita a tabela a 500 linhas por vez).
- Cadastro/edição de clientes e demandas.
- Formulário público em `/cadastro`.
- Gestão de usuários (criar, alterar perfil, ativar/desativar, redefinir senha e excluir), usando a tabela `crm_users`.
- Importação CSV em lotes de até 5.000 linhas por requisição.
- Exportação integral JSON para download.
- A interface não tenta gravar arquivos na Vercel. Restauração automática e histórico de arquivos foram desativados para evitar falsa promessa de armazenamento persistente.

**Ainda não incluídos nesta fase:** envio de WhatsApp/e-mail, campanhas, fila de mensagens, webhook Meta, consentimento/descadastro na interface, restauração automatizada e proteção anti-robô do formulário público. Não divulgar o formulário nem abrir acesso amplo antes de concluir os testes e as proteções de produção.

## 1. Pré-requisitos

- Projeto Supabase já criado e com as tabelas `crm_clients`, `crm_demands`, `crm_events`, `crm_users` e `crm_sessions`.
- `crm_sessions` deve conter `id`, `user_id`, `token_hash`, `expires_at` e `created_at`.
- A chave secreta do Supabase deve ter acesso às tabelas via `service_role` e nunca deve ser colocada no HTML, no GitHub ou em variável `NEXT_PUBLIC_`.
- Conta Vercel conectada ao repositório GitHub.

## 2. Variáveis na Vercel

Em **Project → Settings → Environment Variables**, crie em Production e Preview:

| Nome | Valor |
|---|---|
| `SUPABASE_URL` | URL do projeto Supabase, ex. `https://SEU-PROJETO.supabase.co` |
| `SUPABASE_SECRET_KEY` | chave secreta atual do mesmo projeto (`sb_secret_...`) |

Não cadastre a chave no `index.html`, `cadastro.html`, `.env.example` ou Git. Se a chave já foi exposta em prints, revogue-a e use uma nova.

## 3. Publicar

1. Extraia o ZIP.
2. Crie um repositório privado no GitHub (recomendado, pois o CRM lida com dados pessoais).
3. Envie todos os arquivos desta pasta para a raiz do repositório.
4. Na Vercel, importe esse repositório.
5. Framework Preset: **Other**. Build Command: deixar vazio. Output Directory: deixar vazio. Install Command: `npm install`.
6. Configure as duas variáveis de ambiente antes do primeiro deploy.
7. Faça Deploy.

A Vercel reconhecerá `api/[...path].js` como função e `index.html` como página inicial. `/cadastro` é reescrito para `cadastro.html`.

## 4. Testes pós-deploy

Primeiro abra `https://SEU-DOMINIO.vercel.app/api/health`. A resposta esperada é `{"ok":true,"database":"connected"}`. Se retornar erro, confira as variáveis e permissões do Supabase.

Faça os testes abaixo em Preview, antes de produção:

1. Abra a URL da Vercel. A página de login deve aparecer.
2. Entre com a conta administrativa já importada em `crm_users` (use a senha atual dessa conta; não há senha padrão criada por esta versão).
3. Confirme que o dashboard carrega os 19.582 clientes.
4. Consulte um cliente conhecido; não edite nem exclua dados reais durante o primeiro teste.
5. Teste cadastro com um cliente fictício e depois confirme a gravação no Supabase.
6. Teste cadastro de demanda vinculada ao cliente fictício.
7. Teste alteração de senha com uma conta de homologação, se possível.
8. Baixe uma exportação JSON e confira se o arquivo abre e contém `clients`, `demands` e `events`.
9. Teste `/cadastro` com dados fictícios e confirme o registro no banco.

## 5. Segurança e operação

- Manter o repositório privado.
- Usar uma senha administrativa forte e exclusiva.
- Habilitar MFA no Supabase e na Vercel.
- Não conceder `service_role` ao navegador; a função usa a chave secreta somente no servidor.
- RLS permanece habilitado. A função acessa as tabelas com credencial administrativa.
- Configurar backups gerenciados no Supabase e fazer exportações JSON externas periódicas.
- Não remover os arquivos JSON originais até validar integralmente a aplicação em produção.

## 6. Próxima fase

Após validar esta versão, integrar o módulo de comunicação solicitado: canal duplo, WhatsApp Cloud API e e-mail SMTP. O envio será implementado no backend, com verificação de consentimento, histórico em `crm_messages`, limites de envio e registro de status. Nenhuma mensagem será enviada automaticamente nesta fase.
