# Roteiro de Testes e Demonstração — Transferência de Arquivos (PaPing)

Este roteiro apresenta uma visão geral e prática para validação das funcionalidades de envio seguro de arquivos na rede local (**US-02, US-14, US-17 e US-18**), agrupando os critérios de aceite em **3 cenários rápidos**.

---

## Visão Geral das Funcionalidades Entregues

- **Envio Direto na Rede Local (US-02):** Transferência de arquivos (documentos, PDFs, planilhas, vídeos) entre máquinas da rede sem depender de internet, nuvem ou pen drive, mantendo o arquivo íntegro e verificando previamente se há espaço livre em disco.
- **Arquivos Grandes sem Travar a Máquina (US-14):** O arquivo é enviado em pequenos blocos com verificação automática de integridade (se um bloco falhar, apenas ele é reenviado) e possibilidade de retomar o envio de onde parou em caso de queda de rede, mantendo o uso de memória RAM sempre baixo (< 100 MB).
- **Confirmação de Recebimento e Pasta Segura (US-17):** Nenhum arquivo é salvo sem permissão. O destinatário recebe o aviso `[Y/N] Aceitar arquivo?`. Se aceitar, o arquivo vai exclusivamente para a pasta `Downloads`. Se recusar, tudo é apagado da memória e o remetente recebe o aviso `"Envio Recusado"`.
- **Zero Arquivos Temporários Residuais (US-18):** Ao finalizar, recusar ou fechar o aplicativo, nenhum arquivo temporário (`.tmp`) é deixado na máquina.

---

## Roteiro Prático de Validação (3 Cenários)

> **Preparação:** Abra o aplicativo em dois terminais (um atuando como **Servidor** e outro conectado como **Cliente**).

### Cenário 1: Envio, Confirmação e Recebimento Completo
**Cobre:** *US-02 (Caminho Feliz), US-14 (Baixo uso de RAM e integridade por blocos), US-17 (Caminho Feliz: confirmação `[Y/N]` e pasta `Downloads`) e US-18 (Sem arquivos `.tmp`).*

1. **Ação (Remetente):** No chat, envie um arquivo válido (ex: PDF, DOCX ou vídeo):
   ```text
   /send caminho/do/arquivo.pdf
   ```
2. **Ação (Destinatário):** O sistema exibirá na tela o pedido de autorização:
   ```text
   [Sistema] Arquivo recebido: 'arquivo.pdf' (... bytes). [Y/N] Aceitar arquivo?
   ```
   Digite **`Y`** e pressione **Enter**.
3. **O que validar:**
   - O arquivo é salvo exclusivamente dentro da pasta **`Downloads/`** e abre normalmente, sem qualquer corrupção (**US-02 / US-17**).
   - Durante o envio, o consumo de memória RAM do aplicativo permanece baixo (abaixo de 100 MB, mesmo para arquivos grandes) (**US-14**).
   - Nenhum arquivo temporário (`.tmp`) permanece na pasta após a conclusão (**US-18**).

---

### Cenário 2: Recusa de Arquivo pelo Destinatário
**Cobre:** *US-17 (Caminho Triste: recusa com limpeza de memória e exclusão parcial) e US-18 (Sem arquivos `.tmp`).*

1. **Ação (Remetente):** Envie um arquivo pelo chat:
   ```text
   /send caminho/do/contrato.docx
   ```
2. **Ação (Destinatário):** Quando aparecer o aviso `[Y/N] Aceitar arquivo?`, digite **`N`** e pressione **Enter**.
3. **O que validar:**
   - O pacote de dados é imediatamente descartado da memória RAM e qualquer arquivo parcial/temporário (`.tmp`) é apagado (**US-17 / US-18**).
   - O arquivo **não** aparece na pasta `Downloads`.
   - O remetente recebe na tela a notificação de **`"Envio Recusado"`** (**US-17**).

---

### Cenário 3: Falta de Espaço em Disco e Retomada após Queda de Rede
**Cobre:** *US-02 (Caminho Triste: Disco Cheio) e US-14 (Retomada de transferência e reenvio de bloco falho).*

1. **Validação de Disco Cheio (US-02):**
   - Quando o destino não possui espaço suficiente para o arquivo, a aplicação bloqueia a gravação, remove dados parciais, exibe o alerta amigável **`"Disco Cheio"`** para os usuários e encerra a transferência com segurança.
2. **Validação de Retomada e Integridade em Quedas (US-14):**
   - Caso uma transferência grande seja interrompida (ex: no byte `5.000.000`), ao reconectar basta retomar o envio a partir do ponto onde parou:
     ```text
     /send caminho/do/video.mp4 --resume 5000000
     ```
   - O sistema envia apenas o restante do arquivo (a partir do byte `5.000.001`), garantindo que o arquivo final seja montado perfeitamente na pasta `Downloads/` sem precisar recomeçar do zero.

---

> **Dica rápida (Validação Automatizada):** Caso queira demonstrar todos os cenários acima de uma só vez de forma automática, basta executar `make test` no terminal.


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
