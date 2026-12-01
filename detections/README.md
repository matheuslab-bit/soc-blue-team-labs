# Detecções

Regras próprias do Wazuh, em [wazuh/local_rules.xml](wazuh/local_rules.xml). Os IDs seguem blocos por caso (1001xx = caso 001, 1002xx = caso 002...).

## Catálogo

| Regra | Nível | Fonte | Lógica | ATT&CK | Validada | Falsos positivos esperados |
| --- | --- | --- | --- | --- | --- | --- |
| 100100 | 10 | Sysmon EID 1 | `image` termina em `net.exe`/`net1.exe` **e** `commandLine` contém `localgroup Administrators|Administradores <conta> /add` | T1098 | 30/11/2026 (caso 001) | Provisionamento legítimo feito pela TI, scripts de imagem |
| 100101 | 7 | Sysmon EID 1 | `image` termina em `net.exe`/`net1.exe` **e** `commandLine` contém `user <conta> ... /add` | T1136.001 | 30/11/2026 (caso 001) | Criação de conta pelo suporte |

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

## Planejadas

| Bloco | Caso | Ideia |
| --- | --- | --- |
| 1002xx | 002 | PowerShell com `-EncodedCommand`/`-enc` (Sysmon EID 1) e script block com `FromBase64String`/`IEX` (4104) |
| 1003xx | 003 | `schtasks /create` e escrita em `...\CurrentVersion\Run` (Sysmon EID 1/13) |
| 1004xx | 004 | Mudanças em `/etc/sudoers.d/`, `/etc/passwd` e crontabs (syscheck) |
| 1005xx | 005 | Log de segurança apagado (1102) e mudança de política de auditoria (4719) com nível elevado |
