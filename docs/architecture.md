# Arquitetura do laboratório

## Histórico do ambiente

| Versão | Período | Host | SIEM | Situação |
| --- | --- | --- | --- | --- |
| v1 | nov–dez/2026 | Windows 11 Pro + Hyper-V | Wazuh 4.14.11 | Casos 001 e 002 executados neste ambiente |
| v2 | 17/12/2026 | Fedora 45 + KVM/libvirt | Wazuh 4.14.11 | Validado em 17/12/2026. Registro em [migracao-kvm.md](migracao-kvm.md) |
| v2 | a partir de 18/12/2026 | Fedora 45 + KVM/libvirt | Wazuh 5.0 | **Ambiente atual.** Registro em [migracao-wazuh-5.md](migracao-wazuh-5.md) |

A topologia (rede 10.10.10.0/24 isolada, três VMs, mesmos IPs e dimensionamento) é a mesma nas duas versões; a exceção é o disco do servidor do Wazuh 5.0 (120 GB, contra 60 GB). As seções abaixo descrevem a **v1**, estado registrado em 29–30/11/2026.

O que muda na v2:

- Host Fedora 45 com KVM/libvirt e rede isolada `lab-soc` do libvirt (10.10.10.0/24, host em 10.10.10.1).
- WIN-LAB01 com UEFI, Secure Boot e TPM, renomeado para `WIN-LAB01` (agente 002).
- OpenSSH Server no WIN-LAB01 para administrar a VM pelo terminal do host; o firewall só aceita a porta 22 vinda da rede do laboratório.
- Snapshot `01-baseline` do libvirt nas três VMs, criado em 17/12/2026.

O que muda com o Wazuh 5.0 (18/12/2026):

- Servidor novo **WAZUH5-SRV** no lugar do WAZUH-SRV, com o mesmo IP (10.10.10.10): 4 vCPU, 8 GB, disco de 120 GB (LVM, `/` com 118 GB). O WAZUH-SRV fica desligado, como ponto de retorno.
- Agentes `lnx-lab01` (001) e `win-lab01` (002) atualizados para 5.0.0, com os mesmos IDs.
- Porta 1517/tcp aberta no servidor para o upgrade dos agentes.
- O WAZUH5-SRV ainda tem a placa NAT usada na instalação; a remoção e o snapshot `03-baseline-wazuh5` estão pendentes.
- Regras próprias: só a 100201 precisa ser reescrita no formato do 5.0. Detalhes em [migracao-wazuh-5.md](migracao-wazuh-5.md).

## Componentes (v1)

| Componente | Versão | Recursos | Observações |
| --- | --- | --- | --- |
| Host | Windows 11 Pro build 26300, Hyper-V | 32 GB RAM, 32 CPUs lógicas | Acessa o painel em https://10.10.10.10 |
| WAZUH-SRV | Ubuntu Server 24.04.5 + Wazuh 4.14.11 all-in-one (indexer, manager, dashboard) | 4 vCPU, 8 GB, 60 GB | Instalado com o assistente oficial `wazuh-install.sh -a` |
| WIN-LAB01 | Windows 11 Enterprise Evaluation pt-BR | 2 vCPU, 4 GB, 64 GB | Sysmon v15.22 com a configuração pública SwiftOnSecurity; agente Wazuh 4.14.11-1 |
| LNX-LAB01 | Ubuntu Server 24.04.5 | 1 vCPU, 2 GB, 20 GB | OpenSSH; agente Wazuh 4.14.11-1 |

## Rede e isolamento

- Switch interno do Hyper-V `LAB-SOC`, 10.10.10.0/24, host em 10.10.10.1.
- **Sem NAT e sem rota para a internet** durante os exercícios. Os pacotes foram instalados com uma placa NAT temporária (`INSTALL-NAT`), removida em seguida.
- Sem VPN corporativa, credenciais reais ou dados de produção no host.
- Checkpoint `01-baseline` nas três VMs, para repetir qualquer caso do zero.

## Coleta

| Origem | Canal / arquivo | Como chega ao Wazuh |
| --- | --- | --- |
| WIN-LAB01 | `Security` (4720, 4732, 4733, 4726...) | Configuração padrão do agente |
| WIN-LAB01 | `Microsoft-Windows-Sysmon/Operational` | Bloco `<localfile>` com `log_format eventchannel` acrescentado ao `ossec.conf` |
| WIN-LAB01 | Auditoria de contas e grupos | `auditpol` por GUID (funciona em Windows pt-BR): User Account Management e Security Group Management, êxito e falha |
| LNX-LAB01 | `/var/log/auth.log` (sshd, sudo) | Configuração padrão do agente |

```xml
<!-- Added to C:\Program Files (x86)\ossec-agent\ossec.conf on WIN-LAB01 -->
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

## Horário

As três VMs usam o fuso America/Sao_Paulo. Os relatórios mostram o horário local (UTC-3) e, quando relevante, o UTC do evento.

## Observações de inventário

- Na v1, o Windows respondia `hostname` = `DESKTOP-2VV0BL3`, enquanto o agente aparecia como `win-lab01`; os eventos dos casos 001 e 002 trazem `DESKTOP-2VV0BL3\labadmin`. Em SOC, essa divergência entre nome do ativo no inventário e nome real é comum e precisa ser conhecida pelo analista. Na v2 a VM foi renomeada para `WIN-LAB01`, e o nome real e o do agente agora batem.

## Limitações conhecidas

- Um único endpoint Windows, sem domínio (AD), sem EDR e sem sensor de rede.
- Painel acessado só a partir do host.
- Wazuh mostra no painel apenas eventos que viram alerta (nível 3 ou mais); eventos abaixo disso ficam só no `archives` se ele for habilitado.
