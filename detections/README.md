# Detecções

Regras próprias do Wazuh, em [wazuh/local_rules.xml](wazuh/local_rules.xml). Os IDs seguem blocos por caso (1001xx = caso 001, 1002xx = caso 002...).

A cada mudança, o GitHub Actions confere as regras com o [validate_rules.py](validate_rules.py): XML válido, IDs únicos na faixa 100000-120000, nível de 0 a 16, descrição, IDs do MITRE ATT&CK, regex PCRE2 que compila e regra presente no catálogo abaixo.

> As regras deste diretório estão no formato XML do Wazuh 4.x e foram validadas no 4.14.11. Situação no Wazuh 5.0 (desde 18/12/2026) na seção [Wazuh 5.0](#wazuh-50).

## Catálogo

| Regra | Nível | Fonte | Lógica | ATT&CK | Validada | Falsos positivos esperados |
| --- | --- | --- | --- | --- | --- | --- |
| 100100 | 10 | Sysmon EID 1 | `image` termina em `net.exe`/`net1.exe` **e** `commandLine` contém `localgroup Administrators|Administradores <conta> /add` | T1098 | 30/11/2026 (caso 001) | Provisionamento legítimo feito pela TI, scripts de imagem |
| 100101 | 7 | Sysmon EID 1 | `image` termina em `net.exe`/`net1.exe` **e** `commandLine` contém `user <conta> ... /add` | T1136.001 | 30/11/2026 (caso 001) | Criação de conta pelo suporte |
| 100200 | 10 | Sysmon EID 1 | `image` termina em `powershell.exe`/`pwsh.exe` **e** `commandLine` tem `-e`…`-EncodedCommand` seguido de 16+ caracteres Base64 | T1059.001, T1027 | Não disparou no caso 002 (a 92057 ficou com o evento); disparou em 17/12/2026 (v2) com o `cmd.exe` como pai | Ferramentas de gestão que usam `-EncodedCommand` para evitar problemas de aspas (SCCM, alguns agentes de RMM) |
| 100201 | 8 | PowerShell 4104 | `scriptBlockText` contém `FromBase64String`, `Invoke-Expression` ou `IEX` | T1059.001, T1027 | 05/12/2026 (caso 002) | Scripts de instalação e módulos que usam IEX legitimamente |

## Regras próprias x regras padrão (caso 001)

O mesmo comando gerou alertas das duas camadas:

| Camada | Regra | Nível | O que entrega |
| --- | --- | --- | --- |
| Processo (Sysmon EID 1) | **100100** (própria) | 10 | Quem rodou, com qual comando, a partir de qual processo pai, em qual sessão (`logonId`) e com qual nível de integridade |
| Efeito (Security 4732) | **60154** (padrão) | 12 | Confirmação de que o grupo Administradores mudou, com o SID do membro e mapeamento de compliance (PCI DSS, NIST, HIPAA, GDPR) |

A regra padrão pontua mais alto porque confirma a mudança. A regra própria agrega o contexto que falta no 4732 (o 4732 traz o membro só pelo SID, com nome `-`). As duas se ligam pelo `logonId` `0x26e52e`, com cerca de 6 ms de diferença.

## Achados de tuning

1. **Alerta duplicado.** `net.exe` chama `net1.exe`; os dois processos casam com a regra (`firedtimes 2`). Opções: restringir a `net1.exe` (perde quem chama o binário direto via `net.exe` em versões futuras) ou manter as duas e agrupar na triagem. Decisão atual: manter, porque o processo pai (`net.exe`) é evidência útil.
2. **Tentativa x efeito.** A 100101 disparou também para uma tentativa cancelada no prompt de senha. Regra de processo mostra intenção; só o 4720 prova que a conta existe. Na triagem, toda 100101 precisa ser confirmada com 4720.
3. **Senha em linha de comando.** `net user <conta> <senha> /add` grava a senha no `commandLine` do Sysmon e no índice do SIEM. Isso é um achado por si só (credencial exposta em log). Próxima regra candidata: alertar quando `net user ... /add` vier com um argumento de senha em vez de `*`.
4. **Exceções futuras.** Em ambiente real, a 100100 deveria ganhar uma lista de contas de provisionamento conhecidas (com `<field negate="yes">`) e exigir número de chamado no processo de mudança, não na regra.

## Regras próprias x regras padrão (caso 002)

| Variante | Regra que disparou | Nível | Observação |
| --- | --- | --- | --- |
| `powershell -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand <b64>` | **92057** (padrão) | 12 | A 100200 (própria) não disparou para o mesmo evento |
| `powershell -Command "IEX(...FromBase64String('<b64>'))"` | **100201** (própria) ×2 | 8 | Pai + filho; a 92027 (nível 4) registrou o PowerShell filho |
| Script block já decodificado (texto claro) | Nenhuma | — | Lacuna: o conteúdo real estava no SIEM sem alerta |

## Achados de tuning (caso 002)

1. **Regra própria silenciada por regra padrão.** A 100200 passou no `wazuh-analysisd -t`, mas não gerou alerta: a 92057 casou primeiro. Hipótese: ordem de avaliação entre regras irmãs (padrão antes de local). Teste feito em 17/12/2026 (v2): com o mesmo comando lançado pelo `cmd.exe`, a 100200 disparou às 21:33:28 (nível 10). Ela cobre pais que a 92057 não cobre (Office, `wscript`, `cmd`).
2. **4104 decodificado sem alerta.** Candidata 100202: 4104 com palavras-chave de alto risco (`DownloadString`, `Net.WebClient`, `Invoke-WebRequest`, `Add-MpPreference`, `-bxor`).
3. **Falso positivo da 92213 (nível 15).** O PowerShell cria `%TEMP%\__PSScriptPolicyTest_<aleatório>.ps1` a cada inicialização. Candidata 100203: filha da 92213 com `level="0"` quando `targetFilename` casar com `\\__PSScriptPolicyTest_[a-z0-9]+\.[a-z0-9]+\.(ps1|psm1)$`. Não aplicada ainda.

## Wazuh 5.0

Na migração de 18/12/2026, o relatório de ruleset do `wazuh-migrate.sh` apontou:

- **100100, 100101 e 100200:** não migradas, porque o 5.0 tem regras padrão equivalentes.
- **100201:** ficou de fora. No 5.0 o evento 4104 só gera achado de nível baixo. Pendente: reescrever no formato YAML do 5.0.

O `local_rules.xml` e a checagem automática continuam valendo para o formato 4.x. Equivalências e detalhes em [docs/migracao-wazuh-5.md](../docs/migracao-wazuh-5.md#5-regras-próprias).

## Planejadas

| Bloco | Caso | Ideia |
| --- | --- | --- |
| 100202/100203 | 002 | 4104 com palavras-chave de alto risco; supressão do falso positivo `__PSScriptPolicyTest` da 92213 |
| 1003xx | 003 | `schtasks /create` e escrita em `...\CurrentVersion\Run` (Sysmon EID 1/13) |
| 1004xx | 004 | Mudanças em `/etc/sudoers.d/`, `/etc/passwd` e crontabs (syscheck) |
| 1005xx | 005 | Log de segurança apagado (1102) e mudança de política de auditoria (4719) com nível elevado |
