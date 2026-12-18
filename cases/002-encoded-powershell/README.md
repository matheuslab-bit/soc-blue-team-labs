# Caso 002 — PowerShell com comando codificado em Base64

| | |
| --- | --- |
| **Situação** | Executado em 05/12/2026 · relatório fechado em 06/12/2026 |
| **Ambiente** | Laboratório isolado, dados sintéticos ([arquitetura](../../docs/architecture.md)) |
| **SIEM** | Wazuh 4.14.11 |
| **Ativo** | WIN-LAB01 (`DESKTOP-2VV0BL3`, 10.10.10.20, agente 003) |
| **Janela do caso** | 05/12/2026 23:19:35 → 23:32:05 (UTC-3), 12 min 30 s |
| **Analista** | Matheus Silva |
| **Veredito** | Verdadeiro positivo (atividade simulada) + um falso positivo identificado (regra 92213) |
| **Severidade** | Alta, se ocorresse num ambiente real sem justificativa |

---

## 1. Resumo executivo

Às 23:20 de 05/12, uma sessão administrativa de `labadmin` na estação WIN-LAB01 executou o PowerShell com o comando escondido em Base64 (`-EncodedCommand`), com a janela oculta (`-WindowStyle Hidden`) e ignorando a política de execução (`-ExecutionPolicy Bypass`). Às 23:22, a mesma sessão rodou uma segunda variante, que decodifica o Base64 na memória e executa com `Invoke-Expression` (IEX). É o mesmo padrão usado por loaders, macros maliciosas e ransomware para esconder o que rodam.

O SIEM detectou as duas variantes: a regra padrão **92057** (nível 12) pegou o `-EncodedCommand` e a regra própria **100201** (nível 8) pegou o `FromBase64String` + `IEX` no log de script block (evento 4104). A regra própria **100200**, escrita para o `-EncodedCommand`, **não disparou**: a regra padrão ficou com o evento (ver §8).

O comando foi decodificado de duas formas que deram o mesmo resultado: manualmente no CyberChef e pelo próprio Windows, que gravou o texto claro no evento 4104. O comando era inofensivo (`Write-Output "caso-002 $(Get-Date)"; Get-Process | Select-Object -First 3`). Num ambiente real, PowerShell oculto, com bypass de política e conteúdo codificado, seria escalado mesmo antes de saber o que o comando faz.

## 2. Detecção

| Hora (UTC-3) | Regra | Nível | Descrição | ATT&CK |
| --- | --- | --- | --- | --- |
| **23:20:40.095** | **92057 (padrão)** | **12** | **Powershell.exe spawned a powershell process which executed a base64 encoded command** | T1059.001 |
| 23:20:40 · 23:20:59 · 23:22:05 | 92213 (padrão) | 15 | Executable file dropped in folder commonly used by malware | **Falso positivo** (ver §6) |
| 23:22:05.517 | **100201 (própria)** | 8 | LAB: PowerShell script block decodes Base64 or uses Invoke-Expression | T1059.001, T1027 |
| 23:22:05.562 | **100201 (própria)** | 8 | LAB: PowerShell script block decodes Base64 or uses Invoke-Expression | T1059.001, T1027 |
| 23:22:05.641 | 92027 (padrão) | 4 | Powershell process spawned powershell instance | T1059.001 |
| — | 100200 (própria) | 10 | LAB: PowerShell started with an encoded (Base64) command | **Não disparou** |

## 3. Linha do tempo

Horários do próprio log (UTC-3).

| Hora | Fonte | Evento | Observação |
| --- | --- | --- | --- |
| 23:07–23:15 | Sysmon → 92205, 92021, 92213 | PowerShell criando e apagando arquivos | **Ruído da preparação** (configuração do agente), separado do caso (ver §8) |
| ~23:15–23:18 | — | Preparação: Script Block Logging, canal `Microsoft-Windows-PowerShell/Operational` no agente, regras 100200/100201 | `wazuh-analysisd -t` sem erros antes do restart |
| 23:19:35 | — | Início do caso | `Get-Date` na VM |
| ~23:20 | — | Comando montado e convertido para Base64 (UTF-16LE) | Ver §4.1 |
| 23:20:39 | PowerShell 4104 | Script block **já decodificado**: `Write-Output "caso-002 $(Get-Date)"; Get-Process \| Select-Object -First 3` | ScriptBlock ID `5c9106c8-…-8615e195e400`. Sem alerta (nenhuma regra casa) |
| **23:20:40.095** | Sysmon EID 1 → **92057** | `powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand VwBy…MwA=` | Janela oculta: o console do analista sumiu da tela |
| 23:20:40 / 23:20:58 | Sysmon EID 11 → 92213 | `__PSScriptPolicyTest_*.ps1` criado em `%TEMP%` | Falso positivo |
| 23:22:03 | PowerShell 4104 | `$cmd = '…'` (nova janela) | O comando foi remontado depois que a janela oculta sumiu |
| 23:22:04 | PowerShell 4104 | Script block decodificado `Write-Output "caso-002 …"` | ScriptBlock ID `db41a585-…-1dcc2271f33b`. Sem alerta |
| **23:22:05.517 / .562** | PowerShell 4104 → **100201** ×2 | `IEX ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('VwBy…')))` | Um alerta para o processo pai (linha digitada) e um para o filho |
| 23:22:05.641 | Sysmon EID 1 → 92027 | PowerShell abriu outro PowerShell | Processo filho da variante IEX |
| 23:32:05 | — | Fim do caso | Nada a desfazer; Script Block Logging mantido |

## 4. Evidências

### 4.1 O comando e o Base64

```powershell
$cmd = 'Write-Output "caso-002 $(Get-Date)"; Get-Process | Select-Object -First 3'
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
```

```text
VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAGMAYQBzAG8ALQAwADAAMgAgACQAKABHAGUAdAAtAEQAYQB0AGUAKQAiADsAIABHAGUAdAAtAFAAcgBvAGMAZQBzAHMAIAB8ACAAUwBlAGwAZQBjAHQALQBPAGIAagBlAGMAdAAgAC0ARgBpAHIAcwB0ACAAMwA=
```

O `-EncodedCommand` exige Base64 de texto **UTF-16LE**. Por isso o texto tem um `A` a cada dois caracteres (`VwBy AGkA…`): é o byte zero de cada letra. Esse padrão é uma pista rápida na triagem.

### 4.2 Alerta 92057 — Sysmon EID 1 (variante `-EncodedCommand`)

| Campo | Valor |
| --- | --- |
| `timestamp` | 05/12/2026 23:20:40.095 (UTC-3) |
| `rule` | 92057, nível 12 |
| `commandLine` | `"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand VwByAGkA…MwA=` |
| `image` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` (Windows PowerShell 5.1, 10.0.26100.9818) |
| Processo pai | PowerShell (pela própria descrição da regra 92057) |
| `integrityLevel` | High |
| `currentDirectory` | `C:\WINDOWS\system32\` |
| `hashes` | SHA256 `D8F182560210D43BAAF767D482AD1DC1207372522E91413B9D5E515A875E552D` · MD5 `A1DA1A7056D53AC10F8163B04FE66DFB` · IMPHASH `D13BDC01ABFF6F56AD7B49B3F47C0DE2` |
| Origem | Sysmon EID 1, índice `wazuh-alerts-4.x-2026.12.06` |

**Leitura:** o binário é o `powershell.exe` legítimo da Microsoft. Os três parâmetros juntos (oculto + bypass + codificado) não têm uso administrativo comum e são o motivo da severidade.

### 4.3 Alerta 100201 — PowerShell 4104 (variante IEX)

| Campo | Valor |
| --- | --- |
| `rule` | 100201, nível 8, MITRE T1059.001 / T1027 |
| `channel` | `Microsoft-Windows-PowerShell/Operational` |
| `computer` | `DESKTOP-2VV0BL3` |
| `eventID` / `eventRecordID` | 4104 / 283 |
| `scriptBlockId` | `160df9e4-cc63-4b83-b330-545dfaa1587a` (1 de 1) |
| `scriptBlockText` | `IEX ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('VwByAGkA…MwA=')))` |

Esse 4104 mostra a **camada de fora**, ainda com o Base64. A camada de dentro, já em texto claro, vem em outro 4104 (§4.5).

### 4.4 Decodificação manual (CyberChef)

Receita: **From Base64** → **Decode text (UTF-16LE, 1200)**. Resultado:

```powershell
Write-Output "caso-002 $(Get-Date)"; Get-Process | Select-Object -First 3
```

### 4.5 O Windows já tinha decodificado (4104 no endpoint)

```powershell
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -FilterXPath "*[System[EventID=4104]]" -MaxEvents 30 |
  Where-Object { $_.Message -like "*caso-002*" } | Select-Object TimeCreated, Id, Message | Format-List
```

| TimeCreated | Script block | ScriptBlock ID |
| --- | --- | --- |
| 23:20:39 | `Write-Output "caso-002 $(Get-Date)"; Get-Process \| Select-Object -First 3` | `5c9106c8-6f45-4d02-9004-8615e195e400` |
| 23:22:03 | `$cmd = 'Write-Output "caso-002 $(Get-Date)"; …'` | `3bcdb2c8-84bc-49b8-b4fe-a299610780ec` |
| 23:22:04 | `Write-Output "caso-002 $(Get-Date)"; Get-Process \| Select-Object -First 3` | `db41a585-c47f-4f7a-b812-1dcc2271f33b` |

O bloco das 23:20:39 é o conteúdo do `-EncodedCommand`, gravado em texto claro **1 segundo antes** do alerta 92057. Com Script Block Logging ligado, esconder o comando em Base64 não esconde nada de quem lê o 4104.

## 5. Mapeamento MITRE ATT&CK

| Tática | Técnica | Evidência |
| --- | --- | --- |
| Execution | T1059.001 Command and Scripting Interpreter: PowerShell | 92057, 92027, 100201 |
| Defense Evasion | T1027 Obfuscated Files or Information | `-EncodedCommand` (92057) e `FromBase64String` + IEX (100201) |
| Defense Evasion | T1564.003 Hide Artifacts: Hidden Window | `-WindowStyle Hidden` no `commandLine` do 92057 |
| Defense Evasion | Bypass da política de execução | `-ExecutionPolicy Bypass` (não é uma técnica própria no ATT&CK; reforça a intenção) |

## 6. Correlação e análise

**Duas variantes, dois sensores.** A variante `-EncodedCommand` aparece no **Sysmon** (o Base64 está na linha de comando do processo). A variante IEX aparece melhor no **4104**: na linha de comando há só `-Command "IEX (...)"`, e o que ela executa só fica visível no script block. Um SOC que coleta só um dos dois perde uma das variantes.

**O 4104 tem camadas.** O mesmo IEX gerou um 4104 com a camada de fora (com `FromBase64String`, que virou alerta 100201) e outro com a camada de dentro (texto claro, sem alerta). Na triagem, o analista procura os 4104 vizinhos no tempo, não só o que alertou.

**Pai e filho.** A 100201 disparou duas vezes no mesmo segundo (23:22:05.517 e .562): uma para a linha digitada no PowerShell pai e outra para o PowerShell filho, que a 92027 confirma às 23:22:05.641.

**Falso positivo de nível 15.** A 92213 ("Executable file dropped in folder commonly used by malware") disparou junto com cada execução. O alerta das 23:20:58 mostra `targetFilename` = `C:\Users\labadmin\AppData\Local\Temp\__PSScriptPolicyTest_lvuvd4br.w5m.ps1` (Sysmon EID 11, `eventRecordID` 1449). É um arquivo que o próprio PowerShell cria e apaga para testar a política de execução (AppLocker/WDAC) a cada inicialização. Não tem relação com o comando investigado.

## 7. Hipóteses e decisão

| Hipótese | A favor | Contra |
| --- | --- | --- |
| **H1 — Script administrativo legítimo** (falso positivo) | Conta administrativa conhecida; comando final inofensivo; sem rede, sem persistência | Nenhuma ferramenta de gestão conhecida roda oculta, com bypass e Base64; duas técnicas de ofuscação diferentes em 2 minutos |
| **H2 — Execução ofuscada (loader/stager)** | Oculto + bypass + codificado; segunda variante com IEX na memória; mesma sessão e mesmo conteúdo | O conteúdo decodificado não baixa nada nem altera o sistema |

**Decisão:** H2. **Verdadeiro positivo** (atividade simulada e autorizada no laboratório). O conteúdo inofensivo não muda o veredito: num ataque real, esse primeiro estágio costuma ser um teste antes do payload.

**Severidade: Alta.** Execução ofuscada com privilégio elevado.

**A 92213 é falso positivo** e foi tratada separadamente (§8).

**Encaminhamento (ambiente real):** N2/resposta a incidentes e dono do ativo, com o comando decodificado já anexado.

**Contenção recomendada (ambiente real):**
1. Isolar a estação mantendo o agente do SIEM conectado.
2. Procurar no 4104 e no Sysmon EID 3 (rede) o que veio antes e depois: download, conexão de saída, novos processos.
3. Procurar persistência (tarefas agendadas, chaves Run, serviços), assunto do caso 003.
4. Buscar o mesmo Base64 e o mesmo padrão de parâmetros em outros hosts.

## 8. Ruído e tuning

| Sinal | Classificação | Tratamento |
| --- | --- | --- |
| **100200 não disparou** para o `-EncodedCommand` | Sobreposição com regra padrão | A regra padrão **92057** (nível 12) ficou com o evento. A hipótese mais provável é a ordem de avaliação do Wazuh: as regras padrão da cadeia Sysmon são avaliadas antes das locais, e só a primeira regra que casa entre as irmãs gera o alerta. **Validado em 17/12/2026 (ambiente v2):** com o mesmo comando lançado pelo `cmd.exe`, a 100200 disparou às 21:33:28 (nível 10). Assim, a 100200 cobre o que a 92057 não cobre (PowerShell codificado lançado por Office, `wscript`, `cmd` etc.) |
| 4104 decodificados sem alerta (23:20:39 e 23:22:04) | Lacuna de detecção | O conteúdo real do ataque estava no SIEM, mas sem alerta. Próxima regra candidata: alertar 4104 cujo script block venha de um processo com `-EncodedCommand`, ou com palavras-chave de alto risco (`DownloadString`, `Net.WebClient`, `Invoke-WebRequest`, `Add-MpPreference`) |
| 92213 nível 15 para `__PSScriptPolicyTest_*.ps1` em `%TEMP%` | **Falso positivo** recorrente | Proposta: regra filha da 92213 com `level="0"` quando `targetFilename` casar com `\\__PSScriptPolicyTest_[a-z0-9]+\.[a-z0-9]+\.(ps1|psm1)$`. Nível 15 por arquivo de teste do próprio PowerShell gasta a atenção do analista |
| 92205 / 92021 / 92213 entre 23:07 e 23:15 | Ruído da preparação (agente reiniciado, configuração) | Separado pela janela do caso |
| 100201 em dobro | Esperado (pai + filho) | Agrupar na triagem |

As propostas acima **não foram aplicadas** neste caso. Detalhes das regras em [detections/README.md](../../detections/README.md).

## 9. Lições aprendidas

1. **Base64 não é criptografia.** Decodificar leva segundos, e o padrão `A` a cada dois caracteres denuncia o UTF-16LE do `-EncodedCommand`.
2. **Script Block Logging (4104) é o que mais ajuda contra PowerShell ofuscado.** O Windows grava o que de fato executou, já decodificado.
3. **Sysmon e 4104 se completam.** Sysmon mostra como o processo foi lançado; o 4104 mostra o que ele executou. A variante IEX quase não aparece na linha de comando.
4. **Regra própria pode ficar em silêncio por causa de uma regra padrão.** Validar uma regra é ver ela disparar no evento real, não só passar no `wazuh-analysisd -t`.
5. **Nível alto não é sinônimo de ameaça.** O alerta mais alto do caso (92213, nível 15) era falso positivo.
6. **Janela oculta engana até o analista:** o console sumiu da tela no teste. Um usuário comum não perceberia nada.

## 10. Limitações

- Laboratório com um endpoint Windows, sem domínio, sem EDR e sem sensor de rede.
- O `parentImage` do alerta 92057 não foi registrado no print; a origem PowerShell vem da descrição da regra.
- Com PowerShell como pai, a 92057 fica com o evento; com outro pai, a 100200 dispara (confirmado em 17/12/2026, ver §8).
- O 4104 da linha `$cmd` na primeira janela (antes do A2) não apareceu na consulta (limite de 30 eventos ou janela fechada); não afeta a conclusão.
- O comando é benigno: sem download, sem rede, sem persistência.
- Problema de infraestrutura ao religar o lab: a API do Wazuh (`wazuh-apid`) não subiu com `systemctl restart wazuh-manager` e foi iniciada manualmente com `/var/ossec/bin/wazuh-apid`.

## 11. Como reproduzir

Pré-requisitos em [docs/architecture.md](../../docs/architecture.md); regras em [detections/wazuh/local_rules.xml](../../detections/wazuh/local_rules.xml).

```powershell
# WIN-LAB01 - PowerShell como administrador
# 1) Script Block Logging (evento 4104)
$k = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $k -Force | Out-Null
Set-ItemProperty -Path $k -Name EnableScriptBlockLogging -Value 1 -Type DWord

# 2) No ossec.conf do agente, adicionar e reiniciar o WazuhSvc:
#   <localfile>
#     <location>Microsoft-Windows-PowerShell/Operational</location>
#     <log_format>eventchannel</log_format>
#   </localfile>

# 3) Atividade
$cmd = 'Write-Output "caso-002 $(Get-Date)"; Get-Process | Select-Object -First 3'
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand $b64
powershell.exe -NoProfile -Command "IEX ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('$b64')))"
```

Queries usadas na investigação: [hunting/README.md](../../hunting/README.md).

---

*Evidência sanitizada e sintética. Os hashes são do binário público `powershell.exe` da Microsoft.*
