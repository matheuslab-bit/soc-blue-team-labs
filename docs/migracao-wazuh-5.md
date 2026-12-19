# Migração do SIEM: Wazuh 4.14.11 → Wazuh 5.0

Situação: **executada em 18/12/2026.** Feita no ambiente v2 (Fedora 45 + KVM/libvirt), um dia depois da [migração do hipervisor](migracao-kvm.md). Pendências no fim deste documento.

## Origem e destino

| Item | Antes | Depois |
| --- | --- | --- |
| Servidor | WAZUH-SRV, Ubuntu 24.04.5 | WAZUH5-SRV (VM nova) |
| Wazuh | 4.14.11 all-in-one | 5.0 all-in-one |
| IP na `lab-soc` | 10.10.10.10 | 10.10.10.10 (o mesmo) |
| Recursos | 4 vCPU, 8 GB | 4 vCPU, 8 GB, disco de 120 GB (`/` com 118 GB) |
| Agentes | 001 `lnx-lab01` (10.10.10.30) e 002 `win-lab01` (10.10.10.20), TCP, 4.14.11 | Os mesmos IDs, atualizados para 5.0.0 |

## Estratégia

Optei por subir um **servidor novo com o mesmo IP** em vez de atualizar o WAZUH-SRV no lugar. Assim o servidor antigo fica intacto e, como o endereço não muda, os agentes não precisam ser reconfigurados. A regra é nunca deixar os dois ligados ao mesmo tempo.

Os dados foram levados com a ferramenta oficial **`wazuh-migrate.sh` 5.0.0**: export no servidor antigo e import no novo. Se algo desse errado, o caminho de volta era o snapshot do libvirt.

## Snapshots

| Snapshot | VMs | Momento |
| --- | --- | --- |
| `02-pre-wazuh5` | WAZUH-SRV, LNX-LAB01, WIN-LAB01 | Antes de qualquer mudança |
| `01-wazuh5-instalado` | WAZUH5-SRV | Wazuh 5.0 instalado, ainda sem os dados |
| `02-wazuh5-importado` | WAZUH5-SRV | Depois do import |
| `02-pre-upgrade-agentes` | LNX-LAB01, WIN-LAB01 | Antes do upgrade dos agentes |
| `03-agentes-wazuh5` | WAZUH5-SRV, LNX-LAB01, WIN-LAB01 | Agentes em 5.0.0 |

## Execução

### 1. Preparação (WAZUH-SRV)

- Snapshot `02-pre-wazuh5` nas três VMs.
- Checagens antes do export: versão do Wazuh, Python 3.12.3, `gpg` disponível, espaço em disco, volume de alertas (8,9 MB) e presença do `wazuh-install-files.tar`.
- `wazuh-migrate.sh` conferido pelo sha512 e com `--self-test` antes do uso.

### 2. Export

- Arquivo cifrado com frase (gpg), 4,5 MB, contendo:
  - 2 agentes;
  - usuários;
  - configurações;
  - 2 arquivos de regras, decoders e listas;
  - 1.506 alertas antigos.
- Cópia do arquivo conferida por sha256.
- WAZUH-SRV desligado.

A frase do arquivo não fica registrada neste repositório.

### 3. WAZUH5-SRV

- VM KVM com 4 vCPU, 8 GB e disco de 120 GB (LVM, `/` com 118 GB).
- Duas placas: NAT temporária, só para a instalação, e `lab-soc` com 10.10.10.10/24, sem gateway.
- Instalação all-in-one:

```bash
wazuh-install-5.0.0.sh -a -as 10.10.10.10
```

- Pacotes com assinatura GPG verificada. A instalação levou cerca de 2 minutos.
- Snapshot `01-wazuh5-instalado`.

### 4. Import

- Resultado: `Import finished.`
- Os dois agentes voltaram sozinhos, com os mesmos IDs, porque o servidor manteve o IP.
- Snapshots `02-wazuh5-importado` (WAZUH5-SRV) e `02-pre-upgrade-agentes` (LNX-LAB01 e WIN-LAB01).

### 5. Regras próprias

Resultado do relatório de ruleset do import:

| Regra | O que fazia | Situação no 5.0 | Equivalente padrão apontado pelo relatório | ATT&CK |
| --- | --- | --- | --- | --- |
| 100100 | `net` adicionando conta a Administradores | Não migrada: há equivalente padrão | "SSH authorized_keys modified" | T1098 |
| 100101 | `net` criando conta local | Não migrada: há equivalente padrão | "Domain account created with net user (Sysmon)" | T1136 |
| 100200 | PowerShell com `-EncodedCommand` | Não migrada: há equivalente padrão | "JScript.NET compiler compiled a script file (Sysmon)" | T1027 |
| 100201 | PowerShell 4104 com `FromBase64String` / `Invoke-Expression` / `IEX`, nível 8 | **Ficou de fora.** No 5.0 o evento só gera achado de nível baixo | — | T1059.001, T1027 |

Pendente: reescrever a 100201 no formato do 5.0.

O arquivo [detections/wazuh/local_rules.xml](../detections/wazuh/local_rules.xml) continua no formato XML do 4.x, como registro das regras usadas nos casos 001 e 002.

### 6. Validação

- 10 tentativas de SSH com usuário inexistente contra o `lnx-lab01` geraram achados "Failed authentication attempt" (nível low), um por tentativa.
- A verificar na revalidação: se o 5.0 ainda agrega as tentativas num alerta de força bruta, como a regra 5712 fazia no 4.14.

### 7. Upgrade dos agentes

- Porta 1517/tcp aberta no WAZUH5-SRV e testada a partir dos dois agentes.
- Upgrade com o `wazuh-migrate.sh`:

```bash
wazuh-migrate.sh import --upgrade-agents
```

- 2 de 2 agentes atualizados para 5.0.0, em cerca de 13 minutos.
- Os eventos do Windows/Sysmon voltaram a ser analisados (exemplo: "Local accounts listed with net user (Sysmon)").
- Snapshot `03-agentes-wazuh5` nas três VMs.

## Lições

- O `ssh` do host usa outra porta por padrão. Para as VMs do lab, sempre `-p 22`.
- Quando o mesmo IP passa a ser outra máquina, a chave SSH muda e o cliente recusa a conexão. Remover a chave antiga com `ssh-keygen -R 10.10.10.10`.
- Comandos colados na mesma linha do `ssh` se perdem no pedido de senha. Primeiro conectar, depois colar.

## Próximos passos

- [ ] Reescrever a 100201 no formato YAML do 5.0.
- [ ] Revalidar os casos [001](../cases/001-privileged-local-account/README.md) e [002](../cases/002-encoded-powershell/README.md) no 5.0, incluindo a agregação de força bruta SSH.
- [ ] Investigar o achado alto "Files searched for passwords (PowerShell)" de 18/12/2026 23:32 no `win-lab01`.
- [ ] Remover a placa NAT do WAZUH5-SRV e criar o snapshot `03-baseline-wazuh5`.
