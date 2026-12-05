# Regras de Segurança, Rigor Científico e Repositório Público

Todo agente executor deve respeitar **sem exceções** as regras abaixo.

---

## 1. Segurança para Repositório Público (Zero Dados Sensíveis)

Este repositório será **público**. É estritamente proibido commitar ou salvar em arquivos versionados:
- Credenciais AWS (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, tokens de sessão, perfis reais).
- IDs de conta AWS reais (`123456789012`), ARNs reais com Account ID ou URLs reais de APIs/Function URLs implantadas em conta pessoal (use placeholders como `<FUNCTION_URL>` ou `*.tfvars.example` e coloque outputs reais em arquivos ignorados pelo `.gitignore`).
- Chaves privadas (`.pem`, `.key`, seeds Base64 de produção ou de teste fora de geração efêmera em memória).
- Arquivos de estado do OpenTofu (`*.tfstate`, `*.tfstate.*`, `.terraform/`, `.tofu/`).
- Arquivos `.env` reais (versionar apenas `.env.example` e `terraform.tfvars.example`).

---

## 2. Segurança Criptográfica da Aplicação

1. **Nunca implementar algoritmos criptográficos manualmente.**
   - Ed25519: `crypto/ed25519` (stdlib Go).
   - ML-DSA-65 (FIPS 204): `github.com/cloudflare/circl/sign/mldsa/mldsa65`.
2. **Não gerar novo par de chaves a cada requisição.**
   - Chaves devem ser geradas uma única vez na inicialização (`init`/startup) em modo local/efêmero, ou carregadas de configuração segura (AWS Secrets Manager / SSM Parameter Store com KMS) em ambiente AWS.
3. **Não permitir algorithm confusion (confusão de algoritmo).**
   - O algoritmo informado no token ou pelo cliente **nunca** pode escolher arbitrariamente qual chave ou implementação será usada.
   - Cada endpoint ou verificador deve fixar o algoritmo esperado (`ed25519` ou `mldsa65`) e rejeitar imediatamente tokens cujo cabeçalho/prefixo divirja.
4. **Não alegar compatibilidade com JWT/JWS.**
   - Utilizar formato compacto experimental próprio (`<alg>.<base64url(payload)>.<base64url(sig)>`), claramente documentado, vinculando `<alg>.<base64url(payload)>` na assinatura.
5. **Logs e métricas seguros:**
   - **Nunca** registrar chaves privadas, seeds, tokens completos ou payloads sensíveis em logs (`slog` / CloudWatch).
   - Registrar apenas metadados: algoritmo, operação, duração (ms/µs), tamanho do payload, tamanho da assinatura, resultado (sucesso/erro categorizado).

---

## 3. Rigor Científico e Transparência

1. **Não inventar resultados.** Se um teste na AWS ainda não foi executado, deixe os campos como `PENDING_EXECUTION` / `TBD` — nunca preencha com números estimados disfarçados de medição real.
2. **Não apresentar projeções como medições reais.** Simulações financeiras devem declarar explicitamente todas as premissas (região AWS, preço por GB-segundo ARM64, preço por milhão de requisições, preço de API Gateway/DynamoDB, data da consulta).
3. **Não misturar benchmarks locais com resultados da AWS.**
4. **Não confundir latência HTTP do cliente com `Duration` da Lambda.** Sempre medir e reportar ambos separadamente (junto com `Init Duration` e `Max Memory Used`).
5. **Não comparar payloads diferentes.** Ed25519 e ML-DSA-65 devem sempre assinar exatamente o mesmo conteúdo lógico (256 B, 1 KB e 4 KB).
6. **Não misturar tempo de geração de chaves com tempo de assinatura.**
7. **Registrar sempre o ambiente exato:** versão do Go, versão das dependências (`go.mod`), arquitetura (`arm64`), região AWS, memória configurada e versão do OpenTofu.
