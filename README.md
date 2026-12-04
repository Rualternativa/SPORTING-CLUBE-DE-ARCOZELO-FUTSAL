# SIAP-GR — Sporting Clube de Arcozelo · Futsal

Aplicação web progressiva (PWA) para acompanhamento de guarda-redes de futsal:
avaliação técnica, tática, competitiva, psicológica e física, registo de jogos
em tempo real, planos de desenvolvimento individual e relatórios.

Funciona offline depois do primeiro carregamento e guarda os dados no
`localStorage` do dispositivo.

## Conteúdo

| Ficheiro | Descrição |
| --- | --- |
| `index.html` | Aplicação (interface e lógica) |
| `auth.js` | Autenticação local: login, utilizadores, sessão e painel de super-admin |
| `sw.js` | Service worker (funcionamento offline) |
| `manifest.json` | Metadados PWA |
| `icon.png`, `crest.jpg`, `arena.jpg` | Imagens |
| `LEIA-ME.txt` | Instruções de utilização |

## Publicação

O repositório é servido por **GitHub Pages** a partir do branch `main`
(pasta raiz):

<https://rualternativa.github.io/SPORTING-CLUBE-DE-ARCOZELO-FUTSAL/>

Para usar no iPad: abrir o endereço no Safari e escolher
**Partilhar → Adicionar ao ecrã principal**. Abrir uma vez com ligação à
internet antes de usar offline.

## Acesso

A aplicação está protegida por um ecrã de início de sessão.

- **Utilizador inicial:** `superadmin`
- **Palavra-passe inicial:** fornecida em separado (não é publicada no repositório).

No primeiro acesso, alterar a palavra-passe em **Admin → A minha palavra-passe**.

O perfil **super-admin** pode criar utilizadores (treinadores), repor
palavras-passe, eliminar contas e consultar o registo de acessos.

## Segurança

- Palavras-passe guardadas apenas como hash **PBKDF2-HMAC-SHA256**
  (100 000 iterações, salt aleatório de 16 bytes por utilizador).
- Sessão com expiração por inatividade (30 minutos).
- Bloqueio temporário após 5 tentativas falhadas.
- Comparação de hashes em tempo constante.

**Limitação importante:** sendo uma aplicação estática, a autenticação corre
no browser. Protege contra acessos casuais, mas não substitui autenticação
num servidor. Para proteção efetiva, colocar o site atrás de
Cloudflare Access, Netlify Identity ou equivalente.

## Dados

Os registos ficam no armazenamento local do navegador de cada dispositivo.
Não há sincronização automática. Exportar cópias de segurança em
**Dados → Exportar cópia JSON** regularmente.

## Versão

1.3 — autenticação de super-admin, gestão de utilizadores e registo de acessos.
