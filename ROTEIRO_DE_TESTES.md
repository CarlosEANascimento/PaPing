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
