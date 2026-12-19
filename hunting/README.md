# Queries de caça (Wazuh)

Para usar em **Threat Hunting → Events** (sintaxe DQL do painel do Wazuh). Ajuste o intervalo de tempo antes de rodar.

> Queries escritas e usadas no Wazuh 4.14.11. O lab passou para o Wazuh 5.0 em 18/12/2026 ([registro](../docs/migracao-wazuh-5.md)); os nomes de campos e IDs de regra ainda não foram revalidados no 5.0.

## Contas e grupos no Windows

```text
# Regras próprias do caso 001
rule.id:(100100 or 100101)

# Criação de conta e entrada em grupo local (Security log)
data.win.system.eventID:(4720 or 4732)

# Remoção de grupo e exclusão de conta (remediação ou limpeza de rastros)
data.win.system.eventID:(4733 or 4726)

# Tudo que uma mesma sessão fez (troque pelo logonId do alerta)
data.win.eventdata.logonId:"0x26e52e" or data.win.eventdata.subjectLogonId:"0x26e52e"
```

## Processos (Sysmon EID 1)

```text
# Todo evento Sysmon de um agente
agent.name:win-lab01 and data.win.system.channel:"Microsoft-Windows-Sysmon/Operational"

# Reconhecimento local
data.win.eventdata.image:*whoami.exe or data.win.eventdata.image:*net.exe or data.win.eventdata.image:*net1.exe

# Filhos de um processo específico
data.win.eventdata.parentImage:*net.exe
```

## PowerShell (caso 002)

```text
# Regras próprias do caso 002
rule.id:(100200 or 100201)

# Regra padrão para PowerShell que abre PowerShell com Base64
rule.id:92057

# Todos os script blocks que viraram alerta (4104)
data.win.system.eventID:4104

# Toda execução de PowerShell num intervalo
data.win.eventdata.image:*powershell.exe

# Arquivos criados em pastas usadas por malware (conferir targetFilename antes de escalar)
rule.id:92213
```

No endpoint, os 4104 que **não** viraram alerta (por exemplo, o bloco já decodificado):

```powershell
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -FilterXPath "*[System[EventID=4104]]" -MaxEvents 30 |
  Where-Object { $_.Message -like "*<texto>*" } | Select-Object TimeCreated, Id, Message | Format-List
```

## Linux / SSH

```text
# Tudo de sshd num agente
agent.name:lnx-lab01 and rule.groups:sshd

# Usuário inexistente e força bruta
rule.id:(5710 or 5712)

# Logins bem-sucedidos (para separar o analista do atacante pela origem)
rule.id:5715
```

## Pivôs úteis durante a triagem

| Pergunta | Campo |
| --- | --- |
| Quem rodou? | `data.win.eventdata.user` |
| A partir de onde? | `data.win.eventdata.parentImage`, `data.win.eventdata.parentCommandLine` |
| Mesma sessão? | `data.win.eventdata.logonId` (Sysmon) x `data.win.eventdata.subjectLogonId` (Security) |
| Elevado? | `data.win.eventdata.integrityLevel` |
| Qual conta foi afetada? | `data.win.eventdata.memberSid`, `data.win.eventdata.targetSid` |
| Origem de rede (Linux)? | `data.srcip` |
| O que o PowerShell executou? | `data.win.eventdata.scriptBlockText` (4104) |
| Que arquivo foi criado? | `data.win.eventdata.targetFilename` (Sysmon EID 11) |
