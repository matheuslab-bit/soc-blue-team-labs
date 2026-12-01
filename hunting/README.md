# Queries de caça (Wazuh)

Para usar em **Threat Hunting → Events** (sintaxe DQL do painel do Wazuh). Ajuste o intervalo de tempo antes de rodar.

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
