# Roteiro de Testes

## Pré-requisito (compilação)
```bash
make
```
**O que se espera ver:** Compilação concluída sem erros (`Built target paping` e `Built target paping_tests`).

---

## 1. US-16 - Adicionar tratamento de interrupção (TCP RST)
```bash
./build/paping_tests --gtest_filter=*Test_US16_TcpRst_HandledGracefullyAndLogsStoppedByte*
```
**O que se espera ver:**
- `[mTLS TCP RST] Interrupcao abrupta detectada (read_header) ... - Motivo: Connection reset by peer (tratado sem crash fatal).`
- `[US-16 TCP RST] Recebimento de 'dataset_pesado.bin' interrompido no byte 98304 (Connection reset by peer). Arquivo parcial preservado para retomada.`
- `[US-16 OK] TCP RST tratado sem crash fatal | Byte de parada registrado: 98304 | Servidor continua ativo para reconexao.`
- `[  PASSED  ] 1 test.`

---

## 2. US-13 - Otimizar uso da biblioteca SSL para hardwares leves
```bash
./build/paping_tests --gtest_filter=*Test_US13_LightweightSslOptimization_And_PingTrigger*
```
**O que se espera ver:**
- `[US-13 SSL OK] Cipher negociado: TLS_CHACHA20_POLY1305_SHA256 | ReleaseBuffers: ON | NoCompression: ON | SessionCacheLimit: 64 | Trigger PING -> PONG OK`
- `[  PASSED  ] 1 test.`

*(Alternativa via CLI — Terminal 1 inicia o daemon leve e Terminal 2 dispara o trigger PING):*
```bash
# Terminal 1
./build/paping --daemon --port 8443 --lightweight
```
```bash
# Terminal 2
./build/paping --ping 127.0.0.1 8443 --lightweight
```
**O que se espera ver:**
- Terminal 1: `[Daemon] Perfil SSL leve (US-13): ATIVADO | Ciphers: TLS_CHACHA20_POLY1305_SHA256:... | ReleaseBuffers: ON | NoCompression: ON` e `[Daemon] Trigger 'PING' recebido ... -> respondendo 'PONG' (Cipher: TLS_CHACHA20_POLY1305_SHA256)`.
- Terminal 2: `[PONG] Resposta recebida em ... ms | Cipher TLS 1.3: TLS_CHACHA20_POLY1305_SHA256 | SO_SNDBUF: 4194304 B | SO_RCVBUF: 4194304 B`.

---

## 3. US-15 - Ajustar tamanho de socket.SO_SNDBUF e SO_RCVBUF
```bash
./build/paping_tests --gtest_filter=*Test_US15_SocketBuffers_And_HighThroughputWavTransfer*
```
**O que se espera ver:**
- `[US-15 OK] Client SO_SNDBUF=4194304 B, SO_RCVBUF=4194304 B | Server SO_SNDBUF=4194304 B, SO_RCVBUF=4194304 B | WAV 16 MB integro (... MB/s)`
- `[  PASSED  ] 1 test.`

---

## 4. US-13 - Configurar scripts de inicialização automática no boot (Linux)
```bash
./scripts/install_systemd_service.sh --dry-run
```
```bash
./build/paping_tests --gtest_filter=*Test_US13_SystemdBootScriptsExistAndValid*
```
*(Para instalar e ativar no boot real de um Linux/Raspberry Pi com `systemd`:)*
```bash
sudo ./scripts/install_systemd_service.sh --install
```
**O que se espera ver:**
- No `--dry-run`: exibição da unidade `paping.service` (com `ExecStart=... --daemon --port 8443 --lightweight`, `MemoryMax=100M`, `WantedBy=multi-user.target`) e `[OK] Validacao de script de boot concluida com sucesso.`
- No teste automatizado: `[  PASSED  ] 1 test.`
- No `--install`: `[OK] Servico paping.service configurado para iniciar automaticamente no boot!` seguido de `enabled`.

---
---

# Roteiro de Testes e Demonstração — Segurança, Privacidade e Integridade (PaPing)

Este roteiro apresenta uma visão geral e prática para validação das funcionalidades de segurança da sprint (**US-08, US-17, US-18, US-22 e US-23**), agrupando os critérios de aceite em **4 cenários rápidos**.

---

## Visão Geral das Funcionalidades Entregues

- **Funcionamento em Wi-Fi Fechado e sem Requisições Externas (US-08):** O PaPing funciona 100% dentro da rede local, sem internet. Na inicialização, o aplicativo apenas lê os certificados do disco e abre a porta de escuta. Nenhuma consulta DNS, chamada HTTP ou conexão de saída é feita sem que o usuário digite o IP do servidor. A transferência de PDFs pela rede fechada chega idêntica ao original, byte a byte.
- **Prompt Interativo no Receptor (US-17):** Todo arquivo recebido exige confirmação `[Y/N] Aceitar arquivo?`, que mostra o nome e o tamanho. Agora o prompt só aparece **depois** que a integridade do arquivo foi confirmada (US-22), então o destinatário nunca é chamado a aceitar um arquivo corrompido.
- **Nomes de Arquivo Ocultos no Terminal do Servidor (US-18):** O terminal do servidor nunca mostra o nome original dos arquivos. No prompt, nas confirmações e nas mensagens de erro ou recusa, o nome vira `arquivo_***.<extensão>` (ex: `relatorio_diretoria.pdf` → `arquivo_***.pdf`). Quem envia continua vendo o nome real.
- **Rotina de Hash MD5/SHA256 no Carregamento (US-22):** Ao carregar um arquivo para envio, o PaPing calcula os hashes **MD5** e **SHA256** enquanto lê os blocos, sem reler o arquivo e mantendo a RAM baixa. Os hashes vão no fim da transferência e o receptor confere tudo de ponta a ponta. Se houver qualquer divergência, o arquivo é descartado com o aviso `"Falha de integridade"`. Os dois lados exibem os hashes no terminal.
- **Auditoria de Encriptação TLS 1.3 Obrigatória (US-23):** Ao iniciar, o aplicativo audita a própria configuração de criptografia lendo direto do OpenSSL e se recusa a rodar se TLS 1.3 não for o único protocolo possível. As cifras aceitas são só as AEAD (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` e `TLS_AES_128_GCM_SHA256`). Cada conexão mostra a versão e a cifra negociadas. Clientes ou servidores TLS 1.2 (tentativa de *downgrade*) são rejeitados.

---

## Roteiro Prático de Validação (4 Cenários)

> **Preparação:** Conecte duas máquinas a um roteador Wi-Fi **sem acesso à internet** (ou desconecte o cabo WAN do roteador). Uma máquina será o **Servidor** e a outra o **Cliente**. Para um teste rápido em uma máquina só, use dois terminais com o IP `127.0.0.1`.

### Cenário 1: Inicialização Offline e Auditoria do TLS 1.3
**Cobre:** *US-08 (sem requisições externas na inicialização) e US-23 (auditoria do nível de encriptação TLS 1.3).*

1. **Ação (Qualquer máquina):** Rode a auditoria de criptografia, que não abre nenhuma conexão:
   ```text
   ./build/paping --audit-tls
   ```
2. **Ação (Servidor):** Inicie o servidor normalmente:
   ```text
   ./build/paping --server 8443
   ```
   Em outro terminal da mesma máquina, liste as conexões de rede do processo:
   ```text
   lsof -nP -iTCP -a -c paping
   ```
3. **Ação (Cliente):** Conecte-se ao servidor:
   ```text
   ./build/paping --client <IP_DO_SERVIDOR> 8443
   ```
4. **O que validar:**
   - A auditoria exibe **`APROVADO | Protocolo: TLSv1.3 exclusivo | Legados (SSLv3/TLS1.0/1.1/1.2): bloqueados`** para servidor e cliente, junto com as 3 cifras AEAD permitidas (**US-23**).
   - Logo após iniciar, o `lsof` mostra apenas a porta **`(LISTEN)`**, sem nenhuma conexão `ESTABLISHED` para fora. O aplicativo inicia e funciona sem internet (**US-08**).
   - Ao conectar, o servidor mostra `Nova conexao de ... (CN: ..., TLSv1.3, TLS_AES_256_GCM_SHA384)` e o cliente mostra `Conectado ao servidor (CN: ..., TLSv1.3, ...)` (**US-23**).

---

### Cenário 2: Envio de PDF na Rede Fechada com Prompt e Conferência de Hash
**Cobre:** *US-08 (transferência de PDFs via Wi-Fi fechado), US-17 (prompt interativo no receptor) e US-22 (hash MD5/SHA256 no carregamento).*

1. **Ação (Cliente / Remetente):** Envie um PDF pelo chat:
   ```text
   /send caminho/do/manual_tecnico.pdf
   ```
2. **Ação (Servidor / Destinatário):** Quando o prompt aparecer, digite **`Y`** e pressione **Enter**:
   ```text
   [Sistema] Arquivo recebido: 'arquivo_***.pdf' (... bytes). [Y/N] Aceitar arquivo?
   ```
3. **Ação (Opcional — conferência externa):** Na máquina que recebeu, calcule o hash do arquivo salvo com a ferramenta do sistema:
   ```text
   shasum -a 256 Downloads/manual_tecnico.pdf          (macOS/Linux)
   certutil -hashfile Downloads\manual_tecnico.pdf SHA256   (Windows)
   ```
4. **O que validar:**
   - O PDF foi transferido só pela rede local, sem internet, e abre normalmente a partir da pasta **`Downloads/`** (**US-08**).
   - O destinatário só recebeu o prompt `[Y/N] Aceitar arquivo?`, com o tamanho exato, depois que o arquivo foi totalmente recebido e validado (**US-17**).
   - O remetente exibe `[Integridade] MD5: ...` e `[Integridade] SHA256: ...` logo após o envio. O destinatário exibe os **mesmos** hashes com a marcação **`(conferido com o remetente: OK)`** (**US-22**).
   - O SHA256 calculado pelo `shasum`/`certutil` é idêntico ao exibido pelo PaPing (**US-22**).

---

### Cenário 3: Privacidade dos Nomes de Arquivo no Terminal do Servidor
**Cobre:** *US-18 (ocultar nomes originais de arquivos no terminal do servidor).*

1. **Ação (Cliente):** Envie um arquivo com nome sensível:
   ```text
   /send caminho/do/folha_pagamento_diretoria.xlsx
   ```
2. **Ação (Servidor):** Observe o prompt e responda **`N`** (recusar). Depois, peça ao cliente que reenvie e responda **`Y`** (aceitar).
3. **Ação (Servidor):** Envie um arquivo do próprio administrador para os usuários conectados:
   ```text
   /send caminho/do/contrato_sigiloso.docx
   ```
4. **O que validar:**
   - Em **nenhum momento** o terminal do servidor mostra `folha_pagamento_diretoria` ou `contrato_sigiloso`. O prompt, a recusa (`Envio Recusado ... 'arquivo_***.xlsx'`), a confirmação de salvamento (`Downloads/arquivo_***.xlsx`) e o envio do admin (`Arquivo 'arquivo_***.docx' enviado com sucesso`) mostram apenas o nome mascarado (**US-18**).
   - A extensão continua visível (`.xlsx`, `.docx`, `.pdf`), então o administrador sabe o tipo de arquivo sem conhecer o conteúdo (**US-18**).
   - O cliente (remetente) continua vendo o nome original nas suas confirmações, e o arquivo é gravado em disco com o nome correto (**US-18**).

---

### Cenário 4: Tentativa de Downgrade para TLS 1.2 e Arquivo Adulterado
**Cobre:** *US-23 (Caminho Triste: protocolo inferior ao TLS 1.3) e US-22 (Caminho Triste: hash divergente).*

1. **Validação de Downgrade (US-23):** Com o servidor ativo, tente se conectar forçando TLS 1.2 (mesmo usando um certificado válido da CA do projeto):
   ```text
   openssl s_client -connect <IP_DO_SERVIDOR>:8443 -tls1_2 \
     -cert tests/fixtures/certs/client.crt -key tests/fixtures/certs/client.key \
     -CAfile tests/fixtures/certs/ca.crt
   ```
   - O handshake é recusado (`alert protocol version`) e o servidor mostra `[Sistema] Handshake rejeitado de ...`.
   - O servidor **continua no ar** e aceita normalmente um cliente PaPing legítimo (TLS 1.3) logo em seguida.
2. **Validação de Integridade (US-22):**
   - Se o conteúdo recebido não bater com os hashes MD5/SHA256 calculados pelo remetente no carregamento, o receptor descarta o arquivo **antes** do prompt `[Y/N]`, apaga qualquer `.tmp` e mostra **`"Falha de integridade: hash MD5/SHA256 ... nao confere com o do remetente. Arquivo descartado."`**. Como esse cenário exige adulterar dados em trânsito, ele é demonstrado pelo teste automatizado `Test_US22_HashMismatch_FileDiscarded_BeforePrompt`.

---

> **Dica rápida (Validação Automatizada):** Para demonstrar todos os cenários acima de uma vez, execute `make test`. Os testes desta sprint são: `Test_US08_PDFTransfer_ClosedWiFi_BinaryIntegrity`, `Test_US08_NoExternalRequestsOnStartup`, `Test_US18_MaskFilename_HidesOriginalNames`, `Test_US18_ServerTerminal_NeverShowsOriginalFilename`, `Test_US22_MD5_SHA256_KnownVectors`, `Test_US22_HashMismatch_FileDiscarded_BeforePrompt`, `Test_US23_TLS13_ContextAudit_Approved`, `Test_US23_NegotiatedSession_IsTLS13_WithAEADCipher`, `Test_US23_TLS12_Client_Rejected_ServerSurvives` e `Test_US23_TLS12_Server_RejectedByClient`.
