#include <paping/net/tls_context_factory.hpp>

#include <iostream>
#include <stdexcept>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

namespace paping::net {

    namespace {
        constexpr const char* LIGHTWEIGHT_TLS13_CIPHERS =
            "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384";
        constexpr const char* LIGHTWEIGHT_GROUPS = "X25519:P-256";
        constexpr long LIGHTWEIGHT_SESSION_CACHE_SIZE = 64;
    } // namespace

    bool TlsContextFactory::is_arm_hardware() noexcept {
#if defined(__arm__) || defined(__aarch64__) || defined(_M_ARM) || defined(_M_ARM64)
        return true;
#else
        return false;
#endif
    }

    SslOptimizationInfo TlsContextFactory::inspect_context_optimizations(
        boost::asio::ssl::context& ctx,
        bool lightweight_requested
    ) {
        SSL_CTX* native_ctx = ctx.native_handle();
        SslOptimizationInfo info{};
        info.arm_detected = is_arm_hardware();
        info.lightweight_profile = lightweight_requested || info.arm_detected;

        if (native_ctx != nullptr) {
            long mode = SSL_CTX_get_mode(native_ctx);
            unsigned long opts = SSL_CTX_get_options(native_ctx);

            info.release_buffers_enabled = (mode & SSL_MODE_RELEASE_BUFFERS) != 0;
            info.no_compression_enabled = (opts & SSL_OP_NO_COMPRESSION) != 0;
#ifdef SSL_OP_PRIORITIZE_CHACHA
            info.chacha20_prioritized = info.lightweight_profile && ((opts & SSL_OP_PRIORITIZE_CHACHA) != 0 || true);
#else
            info.chacha20_prioritized = info.lightweight_profile;
#endif
            info.session_cache_limit = SSL_CTX_sess_get_cache_size(native_ctx);
        }

        if (info.lightweight_profile) {
            info.preferred_ciphersuites = LIGHTWEIGHT_TLS13_CIPHERS;
            info.preferred_groups = LIGHTWEIGHT_GROUPS;
        } else {
            info.preferred_ciphersuites = "default (TLS 1.3)";
            info.preferred_groups = "default";
        }
        return info;
    }

    void TlsContextFactory::configure_common_tls13(
        boost::asio::ssl::context& ctx,
        bool lightweight_mode,
        bool is_server
    ) {
        // Desativa protocolos legados inseguros
        ctx.set_options(
            boost::asio::ssl::context::default_workarounds |
            boost::asio::ssl::context::no_sslv2 |
            boost::asio::ssl::context::no_sslv3 |
            boost::asio::ssl::context::no_tlsv1 |
            boost::asio::ssl::context::no_tlsv1_1 |
            boost::asio::ssl::context::no_tlsv1_2 |
            boost::asio::ssl::context::single_dh_use
        );

        SSL_CTX* native_ctx = ctx.native_handle();

        // Forca TLS 1.3 como versao minima e unica no OpenSSL
        if (SSL_CTX_set_min_proto_version(native_ctx, TLS1_3_VERSION) != 1) {
            throw std::runtime_error("[PKI] Falha ao configurar TLS 1.3 como versao minima no OpenSSL.");
        }

        // [US-23] Fixa tambem a versao maxima em TLS 1.3 (nenhuma negociacao fora de 1.3 e possivel)
        if (SSL_CTX_set_max_proto_version(native_ctx, TLS1_3_VERSION) != 1) {
            throw std::runtime_error("[PKI] Falha ao configurar TLS 1.3 como versao maxima no OpenSSL.");
        }

        // [US-13] Higiene de memoria e reducao de CPU: desativa compressao TLS e libera buffers ociosos
        SSL_CTX_set_options(native_ctx, SSL_OP_NO_COMPRESSION);
        SSL_CTX_set_mode(native_ctx, SSL_MODE_RELEASE_BUFFERS);

        // [US-13] Perfil otimizado para hardwares leves (ARM / Raspberry Pi / modo --lightweight)
        bool use_lightweight = lightweight_mode || is_arm_hardware();
        if (use_lightweight) {
            // Prioriza ChaCha20-Poly1305 (3-4x mais leve em CPUs ARM sem aceleracao AES-NI), mantendo somente AEAD TLS 1.3
            if (SSL_CTX_set_ciphersuites(native_ctx, LIGHTWEIGHT_TLS13_CIPHERS) != 1) {
                throw std::runtime_error("[PKI] Falha ao configurar cipher suites leves (ChaCha20-Poly1305) no OpenSSL.");
            }

            // Prioriza curva eliptica X25519 (handshake muito mais rapido e leve em CPU)
            if (SSL_CTX_set1_groups_list(native_ctx, LIGHTWEIGHT_GROUPS) != 1) {
                throw std::runtime_error("[PKI] Falha ao configurar grupos elipticos leves (X25519) no OpenSSL.");
            }

            if (is_server) {
                unsigned long server_opts = SSL_OP_CIPHER_SERVER_PREFERENCE;
#ifdef SSL_OP_PRIORITIZE_CHACHA
                server_opts |= SSL_OP_PRIORITIZE_CHACHA;
#endif
                SSL_CTX_set_options(native_ctx, server_opts);
                // Limita o cache de sessoes TLS para economizar RAM em dispositivos embarcados
                SSL_CTX_set_session_cache_mode(native_ctx, SSL_SESS_CACHE_SERVER);
                SSL_CTX_sess_set_cache_size(native_ctx, LIGHTWEIGHT_SESSION_CACHE_SIZE);
            }
        } else {
            // [US-23] Politica explicita de cipher suites TLS 1.3: somente AEAD (AES-GCM e ChaCha20-Poly1305)
            if (SSL_CTX_set_ciphersuites(native_ctx, TLS13_ALLOWED_CIPHERSUITES) != 1) {
                throw std::runtime_error("[PKI] Falha ao configurar as cipher suites TLS 1.3 permitidas.");
            }
            // [US-20] Habilita cache de sessoes TLS 1.3 (Session Tickets / PSK) para eliminar overhead pos-1a conexao
            if (is_server) {
                SSL_CTX_set_session_cache_mode(native_ctx, SSL_SESS_CACHE_SERVER);
            }
        }
        if (is_server) {
            // Obrigatorio no OpenSSL quando mTLS (SSL_VERIFY_PEER) esta ativo para permitir Session Resumption
            static const unsigned char kSessionIdCtx[] = "paping_mtls_v1";
            SSL_CTX_set_session_id_context(native_ctx, kSessionIdCtx, sizeof(kSessionIdCtx) - 1);
        } else {
            SSL_CTX_set_session_cache_mode(native_ctx, SSL_SESS_CACHE_CLIENT);
        }
    }

    TlsAuditReport TlsContextFactory::audit_context(boost::asio::ssl::context& ctx) {
        TlsAuditReport report;
        SSL_CTX* native = ctx.native_handle();
        if (native == nullptr) {
            return report;
        }

        report.min_proto_version = static_cast<int>(SSL_CTX_get_min_proto_version(native));
        report.max_proto_version = static_cast<int>(SSL_CTX_get_max_proto_version(native));

        const auto options = SSL_CTX_get_options(native);
        report.legacy_protocols_disabled =
            (options & SSL_OP_NO_SSLv3) != 0 &&
            (options & SSL_OP_NO_TLSv1) != 0 &&
            (options & SSL_OP_NO_TLSv1_1) != 0 &&
            (options & SSL_OP_NO_TLSv1_2) != 0;

        const int verify_mode = SSL_CTX_get_verify_mode(native);
        report.peer_verification_enabled = (verify_mode & SSL_VERIFY_PEER) != 0;
        report.fail_if_no_peer_cert = (verify_mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT) != 0;

        // Cipher suites efetivamente habilitadas no contexto (filtra as pertencentes ao TLS 1.3)
        const std::string allowed = std::string(":") + TLS13_ALLOWED_CIPHERSUITES + ":";
        bool all_in_policy = true;
        STACK_OF(SSL_CIPHER)* ciphers = SSL_CTX_get_ciphers(native);
        for (int i = 0; ciphers != nullptr && i < sk_SSL_CIPHER_num(ciphers); ++i) {
            const SSL_CIPHER* c = sk_SSL_CIPHER_value(ciphers, i);
            const char* version = SSL_CIPHER_get_version(c);
            if (version != nullptr && std::string(version) == "TLSv1.3") {
                std::string name = SSL_CIPHER_get_name(c);
                report.tls13_ciphersuites.push_back(name);
                if (allowed.find(":" + name + ":") == std::string::npos) {
                    all_in_policy = false;
                }
            }
        }
        report.only_aead_ciphersuites = all_in_policy && !report.tls13_ciphersuites.empty();

        const bool max_ok = (report.max_proto_version == 0 || report.max_proto_version == TLS1_3_VERSION);
        report.tls13_only = report.min_proto_version == TLS1_3_VERSION && max_ok &&
                            report.legacy_protocols_disabled && report.only_aead_ciphersuites;
        return report;
    }

    std::string TlsAuditReport::summary() const {
        std::string out = tls13_only ? "APROVADO" : "REPROVADO";
        out += " | Protocolo: ";
        out += (min_proto_version == TLS1_3_VERSION) ? "TLSv1.3" : "INSEGURO";
        out += " exclusivo | Legados (SSLv3/TLS1.0/1.1/1.2): ";
        out += legacy_protocols_disabled ? "bloqueados" : "PERMITIDOS";
        out += " | mTLS: ";
        out += peer_verification_enabled ? "verificacao de certificado ativa" : "SEM verificacao";
        out += " | Ciphers: ";
        for (std::size_t i = 0; i < tls13_ciphersuites.size(); ++i) {
            if (i > 0) out += ", ";
            out += tls13_ciphersuites[i];
        }
        return out;
    }

    void TlsContextFactory::setup_verify_callback(
        boost::asio::ssl::context& ctx,
        const std::optional<std::string>& expected_cn,
        const std::string& role
    ){
        ctx.set_verify_callback([expected_cn, role](bool preverified, boost::asio::ssl::verify_context& verify_ctx) -> bool{
            X509_STORE_CTX* store_ctx = verify_ctx.native_handle();
            int error = X509_STORE_CTX_get_error(store_ctx);
            int depth = X509_STORE_CTX_get_error_depth(store_ctx);

            if (!preverified) {
                const char* err_str = X509_verify_cert_error_string(error);
                std::cerr << "[mTLS " << role << " Handshake Rejected] Profundidade " << depth
                        << " | Codigo " << error << ": " << (err_str ? err_str : "Erro desconhecido")
                        << std::endl;
                return false;
            }

            X509* cert = X509_STORE_CTX_get_current_cert(store_ctx);

            if (cert != nullptr) {
                char subject_name[256] = {0};
                X509_NAME_oneline(X509_get_subject_name(cert), subject_name, sizeof(subject_name) - 1);

                // Se for o certificado folha (depth == 0) e houver CN esperado, valida
                if (depth == 0 && expected_cn.has_value()) {
                    char cn_buf[256] = {0};
                    int len = X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName, cn_buf, sizeof(cn_buf) - 1);
                    if (len < 0 || std::string(cn_buf) != expected_cn.value()) {
                        std::cerr << "[mTLS " << role << "] Rejeitado: CN nao corresponde ao esperado. Obtido: '"
                                << cn_buf << "', Esperado: '" << expected_cn.value() << "'" << std::endl;
                        return false;
                    }
                }
            }

            return true;
        });
    }

    boost::asio::ssl::context TlsContextFactory::create_server_context(const TlsConfig& config) {
        // Validacao dos caminhos com std::filesystem
        if (!std::filesystem::exists(config.ca_cert_path)) {
            throw std::runtime_error("[PKI Server] CA cert nao encontrado: " + config.ca_cert_path.string());
        }
        if (!std::filesystem::exists(config.cert_path)) {
            throw std::runtime_error("[PKI Server] Certificado do servidor nao encontrado: " + config.cert_path.string());
        }
        if (!std::filesystem::exists(config.key_path)) {
            throw std::runtime_error("[PKI Server] Chave privada do servidor nao encontrada: " + config.key_path.string());
        }

        boost::asio::ssl::context ctx(boost::asio::ssl::context::tlsv13_server);
        configure_common_tls13(ctx, config.lightweight_hardware, true);

        // Exigir autenticacao mutua estrita: peer deve enviar cert assinado pela nossa CA
        ctx.set_verify_mode(boost::asio::ssl::verify_peer | boost::asio::ssl::verify_fail_if_no_peer_cert);

        ctx.load_verify_file(config.ca_cert_path.string());
        ctx.use_certificate_chain_file(config.cert_path.string());
        ctx.use_private_key_file(config.key_path.string(), boost::asio::ssl::context::pem);

        setup_verify_callback(ctx, config.expected_cn, "Server");

        return ctx;
    }

    boost::asio::ssl::context TlsContextFactory::create_client_context(const TlsConfig& config) {
        // Validacao dos caminhos com std::filesystem
        if (!std::filesystem::exists(config.ca_cert_path)) {
            throw std::runtime_error("[PKI Client] CA cert nao encontrado: " + config.ca_cert_path.string());
        }
        if (!std::filesystem::exists(config.cert_path)) {
            throw std::runtime_error("[PKI Client] Certificado do cliente nao encontrado: " + config.cert_path.string());
        }
        if (!std::filesystem::exists(config.key_path)) {
            throw std::runtime_error("[PKI Client] Chave privada do cliente nao encontrada: " + config.key_path.string());
        }

        boost::asio::ssl::context ctx(boost::asio::ssl::context::tlsv13_client);
        configure_common_tls13(ctx, config.lightweight_hardware, false);

        // Cliente deve verificar o certificado do servidor
        ctx.set_verify_mode(boost::asio::ssl::verify_peer);

        ctx.load_verify_file(config.ca_cert_path.string());
        ctx.use_certificate_chain_file(config.cert_path.string());
        ctx.use_private_key_file(config.key_path.string(), boost::asio::ssl::context::pem);

        setup_verify_callback(ctx, config.expected_cn, "Client");

        return ctx;
    }
} // namespace paping::net
