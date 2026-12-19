# Migração do laboratório: Hyper-V (v1) → KVM/libvirt no Fedora (v2)

Situação: **executado e validado em 17/12/2026** (ver [Registro](#registro)). Este documento é o roteiro da reconstrução. Cada etapa só é marcada como feita com data e evidência, como nos casos.

> Em 18/12/2026 o SIEM foi migrado do Wazuh 4.14.11 para o 5.0, num servidor novo (WAZUH5-SRV) com o mesmo IP. As versões e o disco do servidor citados abaixo são os da v2 com Wazuh 4.14.11. Registro em [migracao-wazuh-5.md](migracao-wazuh-5.md).

## Por que migrar

O host do laboratório passou de Windows 11 Pro + Hyper-V para **Fedora 45 Workstation**. As VMs da v1 não foram reaproveitadas: o ambiente é recriado do zero com a **mesma topologia**, para que os casos e as regras continuem válidos.

KVM é o hipervisor que roda por baixo da maior parte da nuvem pública. Manter o lab nos dois hipervisores mostra que a documentação é suficiente para recriar o ambiente em outra plataforma.

## Equivalência entre as versões

| Item | v1 (Hyper-V) | v2 (KVM/libvirt) |
| --- | --- | --- |
| Host | Windows 11 Pro build 26300 | Fedora 45 Workstation, 32 GB RAM |
| Rede do lab | Switch interno `LAB-SOC`, 10.10.10.0/24 | Rede isolada do libvirt `lab-soc`, 10.10.10.0/24, sem `<forward>` (sem NAT, sem rota) |
| IP do host na rede do lab | 10.10.10.1 | 10.10.10.1 (bridge `virbr-labsoc`) |
| Internet só para instalar | Placa NAT temporária `INSTALL-NAT` | Segunda placa na rede `default` (NAT) do libvirt, removida depois da instalação |
| Ponto de retorno | Checkpoint `01-baseline` | Snapshot `01-baseline` |
| Windows 11 (TPM 2.0 + Secure Boot) | vTPM do Hyper-V | `swtpm` + firmware UEFI (OVMF/edk2) |
| Gerência | Hyper-V Manager | virt-manager e `virsh` |

## VMs (mesmo dimensionamento da v1)

| VM | Sistema | vCPU | RAM | Disco | IP (lab-soc) |
| --- | --- | --- | --- | --- | --- |
| WAZUH-SRV | Ubuntu Server 24.04.x + Wazuh 4.14.x all-in-one | 4 | 8 GB | 60 GB | 10.10.10.10 |
| WIN-LAB01 | Windows 11 Enterprise Evaluation pt-BR | 2 | 4 GB | 64 GB | 10.10.10.20 |
| LNX-LAB01 | Ubuntu Server 24.04.x | 1 | 2 GB | 20 GB | 10.10.10.30 |

Total: 7 vCPU e 14 GB de RAM.

## Roteiro

### 0. Pré-requisitos no host

```bash
sudo dnf install -y @virtualization swtpm swtpm-tools edk2-ovmf
sudo systemctl enable --now libvirtd
sudo usermod -aG libvirt $USER   # depois, sair e entrar de novo na sessão
```

Mídias (ficam fora do repositório, já cobertas pelo `.gitignore`):

- Ubuntu Server 24.04.x (ISO live-server amd64)
- Windows 11 Enterprise Evaluation pt-BR (ISO de 90 dias do Microsoft Evaluation Center)
- Sysmon (Sysinternals) e a configuração pública SwiftOnSecurity

- [ ] Pacotes instalados e usuário no grupo `libvirt`
- [ ] ISOs baixadas em `~/ISOs`

### 1. Rede isolada `lab-soc`

A definição está em [`lab/kvm/lab-soc.xml`](../lab/kvm/lab-soc.xml).

```bash
sudo virsh net-define lab/kvm/lab-soc.xml
sudo virsh net-start lab-soc
sudo virsh net-autostart lab-soc
ip -br addr show virbr-labsoc   # esperado: 10.10.10.1/24
```

- [ ] Rede `lab-soc` ativa, host com 10.10.10.1

### 2. WAZUH-SRV

Criar pelo virt-manager (ou `virt-install`) com 4 vCPU, 8 GB, disco de 60 GB, **duas placas**: `default` (NAT, só para a instalação) e `lab-soc`. Durante a instalação do Ubuntu, configurar IP fixo 10.10.10.10/24 na placa do `lab-soc`, sem gateway.

```bash
# exemplo com virt-install, a validar na execução
virt-install --name WAZUH-SRV --memory 8192 --vcpus 4 --cpu host-passthrough \
  --os-variant ubuntu24.04 --disk size=60,bus=virtio \
  --cdrom ~/ISOs/ubuntu-24.04-live-server-amd64.iso \
  --network network=default,model=virtio \
  --network network=lab-soc,model=virtio
```

Instalação do Wazuh igual à v1 (assistente oficial `wazuh-install.sh -a`).

- [ ] Ubuntu instalado, IP 10.10.10.10 na `lab-soc`
- [ ] Wazuh all-in-one instalado, painel abrindo em https://10.10.10.10 a partir do host

### 3. LNX-LAB01

1 vCPU, 2 GB, 20 GB, mesmas duas placas. IP fixo 10.10.10.30. OpenSSH e agente Wazuh apontando para 10.10.10.10.

- [ ] Agente `lnx-lab01` ativo no painel

### 4. WIN-LAB01

2 vCPU, 4 GB, 64 GB, firmware **UEFI com Secure Boot** e **TPM 2.0 emulado** (no virt-manager: marcar "Personalizar antes de instalar", firmware `OVMF ... secboot` e adicionar TPM tipo emulado, versão 2.0). Disco SATA e placa `e1000e` evitam a etapa de drivers VirtIO; desempenho suficiente para o lab.

```bash
# exemplo com virt-install, a validar na execução
virt-install --name WIN-LAB01 --memory 4096 --vcpus 2 --cpu host-passthrough \
  --os-variant win11 --boot uefi --tpm default \
  --disk size=64,bus=sata \
  --cdrom ~/ISOs/Win11_Enterprise_Eval_ptBR.iso \
  --network network=default,model=e1000e \
  --network network=lab-soc,model=e1000e
```

Depois da instalação, repetir a configuração da v1 (detalhes em [architecture.md](architecture.md)):

- IP fixo 10.10.10.20 na placa do `lab-soc`
- Sysmon com a configuração SwiftOnSecurity
- Agente Wazuh 4.14.x + bloco `<localfile>` do canal `Microsoft-Windows-Sysmon/Operational`
- `auditpol` por GUID: User Account Management e Security Group Management (êxito e falha)
- Script Block Logging (evento 4104), usado no caso 002

- [ ] Windows instalado com TPM e Secure Boot
- [ ] Agente `win-lab01` ativo e eventos do Sysmon chegando

### 5. Isolar e criar o ponto de retorno

1. Remover a placa `default` (NAT) das três VMs (virt-manager → detalhes da VM → remover a NIC, ou `virsh detach-interface`).
2. Conferir que nenhuma VM sai para a internet (`ping 1.1.1.1` deve falhar) e que todas se falam na 10.10.10.0/24.
3. Criar o snapshot `01-baseline` com as VMs desligadas.

```bash
for vm in WAZUH-SRV WIN-LAB01 LNX-LAB01; do
  sudo virsh snapshot-create-as "$vm" 01-baseline "Estado limpo após a migração v2"
done
```

Observação a validar: VMs com firmware UEFI (WIN-LAB01) podem não aceitar snapshot **interno**; nesse caso, usar snapshot externo (`--disk-only`) ou cópia do disco com a VM desligada, e registrar aqui qual método funcionou.

- [ ] Sem rota para a internet nas três VMs
- [ ] Snapshot `01-baseline` criado nas três VMs

### 6. Validação

Repetir a parte de detecção do [caso 001](../cases/001-privileged-local-account/README.md) para confirmar que o ambiente novo se comporta como o antigo:

- [x] Criação de conta local e inclusão no grupo Administradores disparam as regras 100100/100101
- [x] Tentativa de SSH com usuário inexistente em LNX-LAB01 gera alerta
- [x] Workflow `wazuh-rules` continua verde

Com a validação feita, atualizar [architecture.md](architecture.md) (v2 como ambiente atual, com data) e seguir o [ROADMAP](../ROADMAP.md) a partir do caso 003.

## Registro

| Data | Etapa | Evidência | Observações |
| --- | --- | --- | --- |
| 17/12/2026 | Isolamento das VMs | `virsh domiflist` nas três VMs mostra só a rede `lab-soc` | Placas NAT da instalação removidas; `ping 1.1.1.1` falha nas três |
| 17/12/2026 | Agentes | Painel: Active (2), Disconnected (0) | lnx-lab01 (001) e win-lab01 (002), Wazuh 4.14.11 |
| 17/12/2026 21:24 | Snapshot `01-baseline` | `virsh snapshot-list` nas três VMs | Snapshot interno do libvirt |
| 17/12/2026 21:26–21:27 | Validação do caso 001 | 100101 ×2 e 60109 ×2 (21:26:51), 100100 ×2 (21:27:01), 60154 (21:27:14), 5710/5712 no lnx-lab01 (21:27:07) | Mesmas regras do caso original de 30/11 |
| 17/12/2026 21:33 | Revalidação da 100200 (caso 002) | 100200 nível 10 às 21:33:28 | Comando lançado pelo `cmd.exe`, onde a 92057 não se aplica |
