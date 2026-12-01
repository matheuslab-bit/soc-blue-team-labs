# Caso 001 — Conta local privilegiada criada fora de mudança

| | |
| --- | --- |
| **Situação** | Executado em 30/11/2026 · relatório fechado em 01/12/2026 |
| **Ambiente** | Laboratório isolado, dados sintéticos ([arquitetura](../../docs/architecture.md)) |
| **SIEM** | Wazuh 4.14.11 |
| **Ativos** | WIN-LAB01 (`DESKTOP-2VV0BL3`, 10.10.10.20, agente 003) · LNX-LAB01 (10.10.10.30, agente 001) |
| **Janela do caso** | 30/11/2026 23:53:07 → 01/12/2026 00:04:52 (UTC-3), 11 min 45 s |
| **Analista** | Matheus Silva |
| **Veredito** | Verdadeiro positivo (atividade simulada) |
| **Severidade** | Alta, se ocorresse num ambiente real sem mudança aprovada |

---

## 1. Resumo executivo

Às 23:54 de 30/11, uma sessão administrativa da conta `labadmin` na estação WIN-LAB01 criou a conta local `lab.suporte` e a colocou no grupo **Administradores**. Sete minutos depois, a mesma estação fez uma sequência de tentativas de SSH com um usuário inexistente contra o servidor Linux LNX-LAB01, o que gerou um alerta de força bruta. Não havia mudança aprovada para a conta.

O SIEM detectou as duas etapas: a regra própria **100100** (nível 10) e a regra padrão **60154** (nível 12) para a promoção a administrador, e a regra **5712** (nível 10) para a força bruta. Um único identificador de sessão (`logonId 0x26e52e`) liga a criação, a promoção e, no fim, a remoção da conta, mostrando que tudo partiu da mesma sessão interativa.

A conta foi removida do grupo e excluída às 00:04, com os eventos 4733 e 4726 confirmando a remediação. Num ambiente real, o padrão "nova conta administradora + tentativa de acesso a outro servidor logo em seguida" indica **persistência com tentativa de movimentação lateral** e seria escalado.

## 2. Detecção

| Hora (UTC-3) | Regra | Nível | Descrição | ATT&CK |
| --- | --- | --- | --- | --- |
| 23:53:53 | 100101 (própria) | 7 | LAB: local account created via net.exe | T1136.001 |
| 23:54:16 | 100101 (própria) | 7 | LAB: local account created via net.exe | T1136.001 |
| 23:54:34 | 60109 (padrão) | 8 | User account enabled or created (4720) | — |
| **23:54:40** | **100100 (própria)** | **10** | **LAB: account added to local Administrators via net.exe** | **T1098** |
| **23:54:40** | **60154 (padrão)** | **12** | **Administrators Group Changed (4732)** | T1484 |
| 00:01:02 | 5712 (padrão) | 10 | sshd: brute force trying to get access to the system. Non existent user | T1110 |

## 3. Linha do tempo

Horários do próprio log (UTC-3). `net.exe` chama `net1.exe`, então cada comando gera dois eventos de processo.

| Hora | Ativo | Fonte | Evento | Observação |
| --- | --- | --- | --- | --- |
| 23:47–23:52 | WIN-LAB01 / WAZUH-SRV | Vários (92031, 92033, 92205, 92066, 92021, 92213) | Preparação do lab: canal Sysmon no agente, `auditpol`, regras novas | **Ruído de configuração**, separado do caso (ver §8) |
| 23:53:07 | WIN-LAB01 | — | Início do caso | `Get-Date` na VM |
| 23:53:17 / 23:53:23 | WIN-LAB01 | Sysmon EID 1 → 92031 / 92033 (nível 3) | `whoami /all`, `net user`, `net localgroup Administradores` | Reconhecimento (T1033, T1087.001). Antes: Administradores = Administrador, labadmin |
| 23:53:53 | WIN-LAB01 | Sysmon EID 1 → 100101 ×2 | 1ª tentativa de `net user lab.suporte ******** /add` | **Cancelada** no aviso de senha com mais de 14 caracteres. Processo registrado, conta não criada |
| 23:54:16 | WIN-LAB01 | Sysmon EID 1 → 100101 ×2 | 2ª tentativa | Comando aguardando a confirmação S/N |
| 23:54:34.4 | WIN-LAB01 | Security 4720 → 60109 | Conta `lab.suporte` criada (SID `…-1002`) | **Único 4720 do caso.** 18 s depois do processo = tempo do prompt |
| 23:54:34.5 | WIN-LAB01 | Security → 60170 | Conta entra no grupo Usuários | Padrão do Windows para conta nova |
| 23:54:39.48 UTC-3 | WIN-LAB01 | Sysmon EID 1 → **100100** ×2 | `net1 localgroup Administradores lab.suporte /add` | Pai `net.exe`, integridade High, `logonId 0x26e52e` |
| 23:54:39.49 | WIN-LAB01 | Security 4732 → **60154** | Membro `S-1-5-21-…-1002` adicionado a `S-1-5-32-544` | Mesmo `logonId 0x26e52e`, ~6 ms depois |
| 00:01:02–00:01:06 | LNX-LAB01 | auth.log → 5710 (vários), **5712** | `Invalid user naoexiste from 10.10.10.20` | Origem = WIN-LAB01. 11 linhas no auth.log |
| 00:02:04 | LNX-LAB01 | auth.log → 5715 (nível 3) | Login bem-sucedido de `labadmin` vindo de 10.10.10.1 | **Analista** coletando evidência (ver §6) |
| 00:02:26 | LNX-LAB01 | auth.log | `sudo grep` do analista | A própria coleta também é auditada |
| 00:04:36 | WIN-LAB01 | Security 4733 → 60154 | `lab.suporte` removida de Administradores | Remediação |
| 00:04:41.1 | WIN-LAB01 | Security → 60170 | Mudança no grupo Usuários | Efeito da exclusão |
| 00:04:41.2 | WIN-LAB01 | Security 4726 → 60111 | Conta `lab.suporte` excluída | Requerente `labadmin`, mesmo `logonId 0x26e52e` |
| 00:04:52 | WIN-LAB01 | — | Fim do caso | `net user lab.suporte` → erro 2221 (conta não existe) |

## 4. Evidências

### 4.1 Alerta principal — regra 100100 (Sysmon EID 1)

| Campo | Valor |
| --- | --- |
| `timestamp` | 30/11/2026 23:54:40.524 (UTC-3) · `utcTime` 2026-12-01 02:54:39.480 |
| `rule` | 100100, nível 10, `firedtimes` 2, MITRE T1098 (Persistence) |
| `image` | `C:\Windows\System32\net1.exe` (PID 5232) |
| `commandLine` | `C:\WINDOWS\system32\net1 localgroup Administradores lab.suporte /add` |
| `parentImage` | `C:\Windows\System32\net.exe` (PID 5108) |
| `parentCommandLine` | `"C:\WINDOWS\system32\net.exe" localgroup Administradores lab.suporte /add` |
| `user` | `DESKTOP-2VV0BL3\labadmin` |
| `integrityLevel` | High |
| `logonId` | `0x26e52e` · `terminalSessionId` 2 |
| `hashes` | SHA256 `8489DB35375D890314EB8F7CD9E0CBD3866475F4E252865F00F649B0A02FD757` · MD5 `158DB954503C803C0840DD424FB608F8` · IMPHASH `98A56655C7E54BCE7F55B3F01AB5B07E` |
| Binário | `net1.exe` legítimo da Microsoft, versão 10.0.26100.7019 |
| Origem | Sysmon EID 1, `eventRecordID` 855, índice `wazuh-alerts-4.x-2026.12.01` |

**Leitura:** o binário é legítimo (LOLBin). O risco não está no arquivo, e sim no uso: uma sessão elevada criando um novo administrador local. Uma verificação de hash daria "limpo" e não ajudaria; o que decide é o contexto.

### 4.2 Confirmação no Security log — regra 60154 (4732)

| Campo | Valor |
| --- | --- |
| `rule` | 60154, nível 12, "Administrators Group Changed", `mail: true`, MITRE T1484 |
| Quem fez (`subject`) | `labadmin` (SID `…-1001`), `subjectLogonId` `0x26e52e` |
| Membro adicionado | `S-1-5-21-<máquina>-1002` (nome aparece como `-` no evento) |
| Grupo | `S-1-5-32-544` (Administradores) |
| `systemTime` | 2026-12-01T02:54:39.4888Z · `eventRecordID` 19743 |
| Compliance | PCI DSS 8.1.2 / 10.2.5, NIST 800-53 AC.2, HIPAA, GDPR |

O 4732 não traz o nome da conta adicionada, só o SID. O SID `…-1002` é resolvido pelo 4720 das 23:54:34, que criou exatamente essa conta.

### 4.3 Força bruta SSH — LNX-LAB01

```text
sshd: Invalid user naoexiste from 10.10.10.20 port 49691
sshd: Connection reset by invalid user naoexiste 10.10.10.20 port 49691 [preauth]
sshd: Invalid user naoexiste from 10.10.10.20 port 49692
...
```

| Item | Resultado |
| --- | --- |
| `grep -c "Invalid user naoexiste" /var/log/auth.log` | 11 (10 do teste; a 11ª provavelmente de um teste anterior) |
| Alertas `rule.groups:sshd` no Wazuh | 21 |
| 5710 (nível 5) | Vários, 00:01:02–00:01:06 — "Attempt to login using a non-existent user" |
| **5712 (nível 10)** | 00:01:02.283 — correlação por frequência das 5710 |
| Active Response | Não houve (não configurado) |

### 4.4 Remediação

| Hora | Evento | Regra | Detalhe |
| --- | --- | --- | --- |
| 00:04:36.0 | 4733 | 60154 (nível 12) | Removida de Administradores |
| 00:04:41.2 | 4726 | 60111 (nível 8) | Conta excluída; requerente `labadmin`, `logonId 0x26e52e`, alvo SID `…-1002`, `eventRecordID` 20618 |

## 5. Mapeamento MITRE ATT&CK

| Tática | Técnica | Evidência |
| --- | --- | --- |
| Discovery | T1033 System Owner/User Discovery | `whoami /all` (Sysmon EID 1, regra 92031) |
| Discovery | T1087.001 Account Discovery: Local Account | `net user`, `net localgroup Administradores` (92033) |
| Persistence | T1136.001 Create Account: Local Account | `net user lab.suporte … /add` (100101) + 4720 (60109) |
| Persistence / Privilege Escalation | T1098 Account Manipulation | `net localgroup Administradores lab.suporte /add` (100100) + 4732 (60154) |
| Credential Access | T1110.001 Brute Force: Password Guessing | SSH com usuário inexistente a partir de 10.10.10.20 (5710/5712) |
| Lateral Movement (tentativa) | T1021.004 Remote Services: SSH | Mesma origem, logo depois da criação da conta |

## 6. Correlação e análise

**Uma sessão só.** O `logonId 0x26e52e` aparece no Sysmon da promoção (100100), no 4732 (60154) e no 4726 da exclusão. Criação, promoção e remoção vieram da mesma sessão interativa de `labadmin` (`terminalSessionId` 2, integridade High). Num incidente real, o próximo passo seria descobrir **como essa sessão começou** (4624 com o mesmo `logonId`: tipo de logon e origem).

**Intenção x efeito.** A regra 100101 disparou duas vezes (23:53:53 e 23:54:16), mas só existe **um** 4720. A primeira tentativa foi cancelada no aviso de senha longa. Sem cruzar Sysmon com Security log, o analista contaria duas contas criadas.

**Por que a regra padrão pontua mais que a própria.** A 60154 (nível 12) confirma que o grupo mais sensível da máquina mudou. A 100100 (nível 10) não confirma o efeito, mas traz o que o 4732 não tem: comando, processo pai e nome da conta. As duas, ligadas pelo `logonId` com 6 ms de diferença, formam a evidência completa.

**Ligação Windows → Linux.** As tentativas de SSH saíram de 10.10.10.20 (WIN-LAB01) sete minutos depois da promoção. A proximidade no tempo e a origem igual aumentam a severidade: o padrão deixa de ser "suporte criou uma conta" e passa a ser "conta nova + tentativa de acessar outro servidor".

**O analista também aparece no log.** O alerta 5715 (login bem-sucedido às 00:02:04) é do próprio analista coletando evidência: usuário válido (`labadmin`), origem diferente (10.10.10.1, o host) e horário depois do ataque. Ele foi **descartado** como parte do incidente, mas fica registrado. Em SOC, separar a ação do analista da ação investigada é obrigatório.

## 7. Hipóteses e decisão

| Hipótese | A favor | Contra |
| --- | --- | --- |
| **H1 — Atividade administrativa legítima** (falso positivo) | Conta com nome de suporte; feita por uma conta administrativa conhecida; removida em 10 minutos | Nenhuma mudança aprovada; reconhecimento antes da criação; tentativa de SSH com usuário inexistente logo depois |
| **H2 — Persistência + tentativa de movimentação lateral** | Sequência reconhecimento → conta → admin → SSH, toda na mesma janela e a partir do mesmo host; usuário SSH inexistente (adivinhação) | A conta foi removida pela mesma sessão (comportamento atípico para um invasor) |

**Decisão:** H2 sustentada pelas evidências. **Verdadeiro positivo** (atividade simulada e autorizada no laboratório).

**Severidade: Alta.** Novo administrador local fora de mudança é persistência com privilégio máximo na estação. A tentativa de SSH logo em seguida indica intenção de ampliar o acesso.

**Desfecho alternativo (com mudança aprovada):** se existisse um chamado autorizando a conta `lab.suporte`, o caso seria fechado como **falso positivo documentado** para as regras 100100/100101/60154, mas a parte de SSH **continuaria** exigindo explicação, porque nenhum procedimento de suporte justifica tentar logar com um usuário inexistente.

**Encaminhamento (ambiente real):** N2/resposta a incidentes e dono do ativo WIN-LAB01. Pedido de validação ao time de TI sobre a conta.

**Contenção recomendada (ambiente real):**
1. Desabilitar `lab.suporte` (não excluir antes de coletar evidência).
2. Isolar WIN-LAB01 da rede, mantendo o agente do SIEM conectado.
3. Revogar a sessão e redefinir a senha de `labadmin`; investigar a origem do logon (4624 do `logonId 0x26e52e`).
4. Revisar outros hosts em busca de 4720/4732 e de SSH vindo de 10.10.10.20.
5. Revisar o histórico de comandos, tarefas agendadas e chaves Run da estação (persistência adicional).

## 8. Ruído e tuning

| Sinal | Classificação | Tratamento |
| --- | --- | --- |
| 92031, 92033, 92205, 92066, 92021 e um **92213 nível 15** entre 23:47 e 23:52 | Ruído da preparação (configuração do agente, `auditpol`, regras) | Separado pela janela do caso. Num SOC, mudança de configuração com chamado entraria numa janela de manutenção |
| 100100/100101 em dobro | Esperado (`net.exe` → `net1.exe`) | Agrupar na triagem; manter as duas pela evidência do processo pai |
| 100101 sem 4720 correspondente | Tentativa cancelada | Toda 100101 deve ser confirmada com 4720 |
| 5715 às 00:02:04 | Ação do analista | Descartado por origem e usuário |
| Senha da conta no `commandLine` do 100101 | **Achado**: credencial em texto claro no SIEM | Mascarada neste relatório. Recomendação: criar contas com `net user <conta> * /add` (pede a senha) e alertar quando `/add` vier com senha no comando |

Detalhes das regras e próximos ajustes em [detections/README.md](../../detections/README.md).

## 9. Lições aprendidas

1. **Processo não é efeito.** Regras de processo (Sysmon) disparam na tentativa; só o Security log prova a mudança. Uma investigação séria cruza os dois.
2. **O `logonId` é a cola da investigação no Windows.** Ele liga Sysmon e Security log e responde "foi a mesma pessoa, na mesma sessão?".
3. **O 4732 não diz o nome da conta.** Resolver o SID pelo 4720 é parte do trabalho.
4. **LOLBin com hash limpo continua sendo suspeito** quando o contexto é ruim.
5. **Ferramentas de admin vazam segredo.** Senha em linha de comando vai parar no SIEM, e quem tem acesso ao SIEM passa a ter a senha.
6. **O analista deixa rastro.** O próprio login e o `sudo grep` da coleta aparecem nos logs e precisam ser separados.
7. **Nome do ativo ≠ hostname real.** O agente `win-lab01` reporta eventos como `DESKTOP-2VV0BL3`. Inventário desatualizado atrasa a triagem.

## 10. Limitações

- Laboratório com um endpoint Windows, sem domínio, sem EDR e sem sensor de rede.
- O evento 4624 que abriu a sessão `0x26e52e` não foi coletado neste caso.
- Não confirmado: alerta específico do `whoami.exe` e a visualização no módulo MITRE ATT&CK do painel.
- Diferença de cerca de 2 s entre o horário das 5710/5712 no Wazuh (a partir de 00:01:02) e o do `auth.log` (00:01:04): a verificar o sincronismo de horário entre LNX-LAB01 e WAZUH-SRV.
- Não houve resposta automática (Active Response); planejada para o caso 006.

## 11. Como reproduzir

Pré-requisitos e montagem em [docs/architecture.md](../../docs/architecture.md); regras em [detections/wazuh/local_rules.xml](../../detections/wazuh/local_rules.xml). Partindo do checkpoint `01-baseline`:

```powershell
# WIN-LAB01 - PowerShell como administrador
whoami /all
net user
net localgroup Administradores            # em inglês: Administrators
net user lab.suporte * /add               # "*" pede a senha e evita gravá-la no log
net localgroup Administradores lab.suporte /add

# Tentativas de SSH com usuário inexistente
1..10 | ForEach-Object { ssh -o ConnectTimeout=3 -o BatchMode=yes -o StrictHostKeyChecking=accept-new naoexiste@10.10.10.30 exit 2>$null; Start-Sleep -Milliseconds 500 }

# Limpeza
net localgroup Administradores lab.suporte /delete
net user lab.suporte /delete
```

Queries usadas na investigação: [hunting/README.md](../../hunting/README.md).

---

*Evidência sanitizada: a senha da conta de teste foi removida, e a parte do SID que identifica a máquina foi abreviada. Os hashes são do binário público `net1.exe` da Microsoft.*
