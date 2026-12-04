# SIAP-GR — Sporting Clube de Arcozelo · Futsal

Aplicação web progressiva (PWA) para acompanhamento de guarda-redes de futsal:
avaliação técnica, tática, competitiva, psicológica e física, registo de jogos
em tempo real, planos de desenvolvimento individual e relatórios.

Os dados são guardados numa base de dados **PostgreSQL** (Supabase) e
sincronizados entre dispositivos. A aplicação continua a funcionar sem
internet, sincronizando quando a ligação regressa.

## Endereço

<https://rualternativa.github.io/SPORTING-CLUBE-DE-ARCOZELO-FUTSAL/>

Para usar no iPad: abrir no Safari e escolher
**Partilhar → Adicionar ao ecrã principal**.

## Ficheiros

| Ficheiro | Descrição |
| --- | --- |
| `index.html` | Aplicação (interface e lógica) |
| `auth.js` | Login, perfis, painel de administração e estado de sincronização |
| `cloud.js` | Ligação ao Supabase: autenticação, gravação e tempo real |
| `vendor/supabase.js` | Biblioteca Supabase (incluída para funcionar offline) |
| `sw.js` | Service worker (funcionamento offline) |
| `supabase/schema.sql` | Esquema da base de dados (tabelas, RLS, funções) |
| `manifest.json`, `icon.png`, `crest.jpg`, `arena.jpg` | Metadados e imagens |
| `LEIA-ME.txt` | Instruções de utilização |

## Acesso

- **Super-admin inicial:** `rualternativa@gmail.com`
- A palavra-passe é fornecida em separado e deve ser alterada no primeiro acesso
  (**Admin → A minha palavra-passe**).

Perfis:

| Perfil | Permissões |
| --- | --- |
| `super` | Tudo + painel Admin (criar/desativar utilizadores, repor palavras-passe) |
| `admin` | Usar a aplicação |
| `pending` | Sem acesso (conta criada mas ainda não autorizada) |

## Base de dados

O esquema está em `supabase/schema.sql` e é **idempotente** (pode ser executado
novamente). Cria:

- `profiles` — utilizadores e perfis;
- `club_state` — estado do clube (jogadores, jogos, treinos, avaliações, PDI);
- `app_config` — código de instalação de uso único.

Segurança:

- **RLS** ativa em todas as tabelas;
- `anon` não tem acesso a dados;
- `authenticated` só lê o próprio perfil; o super-admin lê todos;
- escritas em `profiles` apenas através de funções `security definer`
  (`bootstrap_super`, `admin_set_user`);
- a chave usada no site é a **publishable/anon**, pública por desenho — a
  autorização é feita pelo RLS, não pela chave.

## Sincronização

- Gravação automática com *debounce* (~0,6 s) e controlo de versão (`rev`).
- Em conflito, a última gravação vence e o estado é recarregado.
- Alterações de outros dispositivos chegam por **Realtime** e são aplicadas
  sem interromper um campo em edição.
- Sem rede: o estado fica em `localStorage` e sobe quando a ligação regressa.
- A sessão permite uso offline até 7 dias no mesmo dispositivo.

## Notas

- Não há eliminação definitiva de contas na aplicação (a API pública não o
  permite); para apagar, usar Supabase → Authentication → Users.
- Contas internas (`@siapgr.local`) não recebem email de recuperação; a
  palavra-passe é alterada pelo próprio após entrar.
- O ícone é genérico, não o emblema oficial.

## Versão

2.0 — base de dados na nuvem, sincronização em tempo real e login no servidor.
