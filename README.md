# SOC Blue Team Labs

Um SOC em miniatura, montado do zero no Hyper-V e migrado para KVM/libvirt no Fedora: telemetria de Windows (Security log + Sysmon) e Linux chegando num SIEM Wazuh, regras de detecção próprias, caça com queries e cada caso fechado com um relatório de incidente.

[Português](README.md) | [English](README.en.md)

[![Wazuh rules](https://github.com/matheuslab-bit/soc-blue-team-labs/actions/workflows/wazuh-rules.yml/badge.svg)](https://github.com/matheuslab-bit/soc-blue-team-labs/actions/workflows/wazuh-rules.yml)

## Em 30 segundos

- **Casos investigados de ponta a ponta:** atividade simulada no lab → alerta no SIEM → triagem com linha do tempo, hipóteses e correlação → decisão → remediação → tuning da regra.
- **Detecções próprias** em XML do Wazuh, mapeadas no MITRE ATT&CK, comparadas com as regras padrão.
- **Queries de caça** prontas para copiar no Wazuh (Threat Hunting).
- **Só o que foi executado conta:** cada caso traz a data, os IDs de evento e de regra que realmente apareceram e o que ficou sem confirmar.

**Por onde começar:** [Caso 001 — Conta local privilegiada criada fora de mudança](cases/001-privileged-local-account/README.md) e [Caso 002 — PowerShell codificado em Base64](cases/002-encoded-powershell/README.md).

## O ambiente

Três VMs numa rede interna isolada, **sem rota para a internet** durante os testes:

```mermaid
flowchart LR
    host["Host Windows 11 Pro<br/>Hyper-V · 10.10.10.1<br/>(acesso ao painel)"]
    sw["Switch interno LAB-SOC<br/>10.10.10.0/24 · sem NAT"]
    wz["WAZUH-SRV · 10.10.10.10<br/>Wazuh 4.14.11 all-in-one<br/>indexer + manager + dashboard"]
    win["WIN-LAB01 · 10.10.10.20<br/>Windows 11 Enterprise<br/>Sysmon + agente Wazuh"]
    lnx["LNX-LAB01 · 10.10.10.30<br/>Ubuntu Server 24.04<br/>OpenSSH + agente Wazuh"]
    host --- sw
    sw --- wz
    sw --- win
    sw --- lnx
    win -- "1514/1515 tcp" --> wz
    lnx -- "1514/1515 tcp" --> wz
```

Detalhes de versões, recursos, isolamento e coleta em [docs/architecture.md](docs/architecture.md).

> **Migração concluída (v2, validada em 17/12/2026):** o laboratório foi recriado com a mesma topologia em **Fedora 45 + KVM/libvirt**, com rede isolada definida em código ([lab/kvm/lab-soc.xml](lab/kvm/lab-soc.xml)). Roteiro e registro em [docs/migracao-kvm.md](docs/migracao-kvm.md). Os casos 001 e 002 foram executados na v1 (Hyper-V).

## Casos

| # | Caso | ATT&CK | Fontes | Situação |
| --- | --- | --- | --- | --- |
| 001 | [Conta local privilegiada criada fora de mudança + SSH com usuário inexistente](cases/001-privileged-local-account/README.md) | T1087.001, T1136.001, T1098, T1110 | Sysmon EID 1, Security 4720/4732/4733/4726, auth.log | **Executado em 30/11/2026** |
| 002 | [PowerShell com comando codificado (Base64), janela oculta e IEX](cases/002-encoded-powershell/README.md) | T1059.001, T1027, T1564.003 | Sysmon EID 1/11, PowerShell 4104 | **Executado em 05/12/2026** |
| 003 | Persistência por tarefa agendada e chave Run | T1053.005, T1547.001 | Sysmon EID 1/13, Security 4698 | Planejado |
| 004 | Linux: usuário com sudo e persistência por cron, com FIM | T1136.001, T1548.003, T1053.003 | syscheck (FIM), auth.log | Planejado |
| 005 | Evasão: log de segurança apagado e auditoria alterada | T1070.001, T1562.002 | Security 1102/4719 | Planejado |
| 006 | Resposta automática: bloqueio de força bruta SSH | T1110 + Active Response | auth.log, firewall-drop | Planejado |
| 007 | Mini-campanha encadeada, investigada como um incidente só | Vários | Todas | Planejado |

O plano detalhado está no [ROADMAP](ROADMAP.md).

## Detecções

| Regra | Nível | O que detecta | ATT&CK | Validada |
| --- | --- | --- | --- | --- |
| [100100](detections/wazuh/local_rules.xml) | 10 | `net.exe`/`net1.exe` adicionando conta ao grupo Administradores (inglês e pt-BR) | T1098 | 30/11/2026, caso 001 |
| [100101](detections/wazuh/local_rules.xml) | 7 | `net.exe`/`net1.exe` criando conta local | T1136.001 | 30/11/2026, caso 001 |
| [100200](detections/wazuh/local_rules.xml) | 10 | PowerShell iniciado com `-EncodedCommand` (e abreviações) + Base64 | T1059.001, T1027 | **Não disparou** no caso 002 (regra padrão 92057 ficou com o evento); a validar com pai não-PowerShell |
| [100201](detections/wazuh/local_rules.xml) | 8 | Script block (4104) com `FromBase64String` ou `Invoke-Expression`/`IEX` | T1059.001, T1027 | 05/12/2026, caso 002 |

Catálogo, decisões de projeto e resultados de tuning em [detections/README.md](detections/README.md).

## Como eu investigo

1. **Alerta não é veredito.** Começo pelo que o alerta diz e vou atrás do que ele não diz: processo pai, usuário, sessão, origem.
2. **Linha do tempo com o horário do log,** nunca de memória. Relógios sincronizados entre as máquinas.
3. **Correlação por chave técnica.** No caso 001, o mesmo `logonId` ligou a criação, a promoção e a remoção da conta numa única sessão.
4. **Intenção x efeito.** O Sysmon mostra o comando (a intenção); o Security log mostra o que mudou (o efeito). Os dois juntos evitam conclusões erradas.
5. **Toda hipótese tem evidência contra e a favor,** e o falso positivo plausível é escrito antes da decisão.
6. **Evidência publicada é sanitizada:** senhas de linha de comando mascaradas, nada de dado real.

Modelo usado nos relatórios: [templates/incident-report.md](templates/incident-report.md).

## Estrutura

```
.
├── cases/          # um diretório por caso, com relatório e evidência sanitizada
├── detections/     # regras próprias (Wazuh), catálogo e checagem automática
├── hunting/        # queries de caça usadas nos casos
├── docs/           # arquitetura e montagem do lab
├── templates/      # modelo de relatório de incidente
└── ROADMAP.md
```

## Sobre mim

Trabalho com TI desde 2014: Active Directory, GPO, Hyper-V, redes, FortiGate e monitoramento com Zabbix e PRTG. Hoje sou analista N2 de telecom e VoIP, acostumado a ir até a causa raiz em logs e capturas de pacote. Este repositório registra a minha prática de Blue Team. Meus outros labs: [microsoft-infra-labs](https://github.com/matheuslab-bit/microsoft-infra-labs) e [google-cloud-portfolio](https://github.com/matheuslab-bit/google-cloud-portfolio).

[LinkedIn](https://linkedin.com/in/matheus-s-ti) · [matheus.silva.gcp@gmail.com](mailto:matheus.silva.gcp@gmail.com)

---

Laboratório isolado, com contas e dados fictícios. Nenhum sistema de produção, dado de cliente ou credencial real foi usado. Toda atividade "maliciosa" é benigna e reversível.
