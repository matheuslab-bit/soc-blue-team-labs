# Roadmap

Cada caso segue o mesmo ciclo: **simular → detectar → investigar → responder → ajustar a regra → relatar**. Um caso só muda para "Executado" com data e evidência.

Tudo roda no mesmo laboratório isolado, sem internet: Wazuh 5.0, WIN-LAB01 com Sysmon e LNX-LAB01, em KVM/libvirt. Antes de cada caso, voltar ao snapshot de baseline (ou criar um novo snapshot). Depois da migração para o Wazuh 5.0, o baseline passa a ser o `03-baseline-wazuh5`, ainda a criar.

## Migração do laboratório (dezembro de 2026)

O host mudou de Windows 11 + Hyper-V para Fedora 45 + KVM/libvirt, e depois o SIEM foi do Wazuh 4.14.11 para o 5.0:

| Etapa | Entregáveis | Situação |
| --- | --- | --- |
| Rede isolada `lab-soc` em código | [lab/kvm/lab-soc.xml](lab/kvm/lab-soc.xml) | Feito em 17/12/2026 |
| WAZUH-SRV, LNX-LAB01 e WIN-LAB01 recriados | Agentes ativos no painel, snapshot `01-baseline` | Feito em 17/12/2026 |
| Validação da v2 | Detecção do caso 001 repetida com evidência; 100200 testada com o `cmd.exe` como pai | Feito em 17/12/2026 |
| Wazuh 5.0 | WAZUH5-SRV com o mesmo IP, dados migrados, agentes em 5.0.0 | Feito em 18/12/2026 |
| Pendências do Wazuh 5.0 | 100201 reescrita no formato YAML do 5.0; casos 001 e 002 revalidados; achado "Files searched for passwords (PowerShell)" de 18/12 investigado; placa NAT removida e snapshot `03-baseline-wazuh5` | A fazer |

Roteiros e registros em [docs/migracao-kvm.md](docs/migracao-kvm.md) e [docs/migracao-wazuh-5.md](docs/migracao-wazuh-5.md). Os casos 003 a 007 são retomados depois das pendências do Wazuh 5.0, com novas datas. As regras novas desses casos precisam ser escritas no formato do 5.0.

## Semana 1 (dezembro de 2026)

| Dia | Caso | Por que importa num SOC | Entregáveis |
| --- | --- | --- | --- |
| 30/11 | **001 — Conta local privilegiada + SSH** | Persistência e força bruta são os alertas mais comuns de N1/N2 | Relatório, regras 100100/100101 — **executado** |
| 05/12 | **002 — PowerShell codificado (Base64)** | É a forma mais usada para esconder comandos em ataques reais (loaders, macros, ransomware) | Script Block Logging (4104), regras 100200/100201, Base64 decodificado na triagem — **executado** |
| 02/12 | **003 — Persistência: tarefa agendada e chave Run** | Depois do acesso inicial, o invasor quer sobreviver a um reboot | Sysmon EID 1/13, Security 4698, regras 1003xx, checklist de caça a persistência |
| 03/12 | **004 — Linux: sudo, cron e integridade de arquivos (FIM)** | Mostra Linux além do SSH e o uso do FIM do Wazuh com diff do arquivo | syscheck em tempo real em `/etc/sudoers.d`, `/etc/passwd`, `/etc/cron.d`; regras 1004xx |
| 04/12 | **005 — Evasão: log apagado e auditoria alterada** | Apagar o log é sinal de alta confiança; um SOC precisa ver isso na hora | Security 1102 e 4719, regra de nível alto, discussão de por que o SIEM ainda tem o evento |
| 05/12 | **006 — Resposta automática a força bruta SSH** | Sai do "detectei" para o "contive": Active Response do Wazuh | `firewall-drop` disparado pela 5712, bloqueio e desbloqueio com evidência. No Wazuh 5.0, ainda a verificar se existe alerta equivalente de força bruta SSH |
| 06/12 | **007 — Mini-campanha encadeada** | Investigar uma história inteira, não alertas soltos, é o que separa N1 de N2 | Cadeia 002 → 003 → 001 → 005 executada de uma vez, um relatório só, camada do ATT&CK Navigator com a cobertura |

## Depois da semana 1

- **Matriz de cobertura:** tabela técnica ATT&CK x regra x caso, e camada exportada do ATT&CK Navigator.
- **Vídeo de 5 minutos** explicando o caso 001 (treino para "me conta um alerta que você investigou").
- **Sigma:** reescrever as regras próprias em Sigma, para mostrar detecção independente de ferramenta.
- **Suricata** na rede do lab (sensor de rede), ponte para monitoramento de SIP/VoIP.
- **Active Directory:** reaproveitar o DC do `microsoft-infra-labs` para casos de Kerberos, contas de domínio e GPO.
- **Microsoft Sentinel / Defender:** repetir um caso num tenant de avaliação, alinhado à SC-200.

## Regras de trabalho

- Só dados sintéticos e laboratório isolado.
- Evidência publicada é sanitizada.
- O que não foi visto fica escrito como "não confirmado".
