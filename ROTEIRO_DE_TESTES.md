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
