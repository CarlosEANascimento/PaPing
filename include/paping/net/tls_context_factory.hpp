#pragma once

#include <filesystem>
#include <string>
#include <optional>
#include <vector>
#include <boost/asio/ssl.hpp>

namespace paping::net {
    struct TlsConfig {
        std::filesystem::path ca_cert_path;     // Caminho da CA privada confiavel
        std::filesystem::path cert_path;        // Certificado da entidade (server ou client)
        std::filesystem::path key_path;         // Chave privada da entidade
        std::optional<std::string> expected_cn; // Opcional: Validacao adicional de CN
        /**
         * @brief [US-13] Ativa otimizacoes do OpenSSL para hardwares leves (ARM / Raspberry Pi):
         * prioriza cipher TLS_CHACHA20_POLY1305_SHA256 (muito mais leve sem AES-NI),
         * curva eliptica X25519, SSL_MODE_RELEASE_BUFFERS e cache de sessao reduzido.
         */
        bool lightweight_hardware{false};
    };

    /**
     * @brief [US-13] Resumo das otimizacoes SSL aplicadas em um contexto OpenSSL.
     */
    struct SslOptimizationInfo {
        bool lightweight_profile{false};
        bool arm_detected{false};
        bool release_buffers_enabled{false};
        bool no_compression_enabled{false};
        bool chacha20_prioritized{false};
        std::string preferred_ciphersuites;
        std::string preferred_groups;
        long session_cache_limit{0};
    };

    /**
     * @brief [US-23] Politica de cipher suites TLS 1.3 aceitas (somente AEAD de 128/256 bits).
     */
    inline constexpr const char* TLS13_ALLOWED_CIPHERSUITES =
        "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";

    /**
     * @brief [US-23] Relatorio de auditoria do nivel de encriptacao de um contexto TLS.
     */
    struct TlsAuditReport {
        int min_proto_version{0};          // Ex: TLS1_3_VERSION (0x0304)
        int max_proto_version{0};          // 0 = "maior suportada" no OpenSSL
        bool legacy_protocols_disabled{false}; // SSLv3, TLS 1.0, 1.1 e 1.2 desativados via SSL_OP_NO_*
        bool peer_verification_enabled{false}; // SSL_VERIFY_PEER
        bool fail_if_no_peer_cert{false};      // SSL_VERIFY_FAIL_IF_NO_PEER_CERT (mTLS estrito no servidor)
        std::vector<std::string> tls13_ciphersuites; // Cipher suites TLS 1.3 habilitadas
        bool only_aead_ciphersuites{false};     // Todas as suites TLS 1.3 habilitadas pertencem a politica
        bool tls13_only{false};                 // Resultado final: TLS 1.3 e o UNICO protocolo possivel

        /**
         * @brief Resumo legivel em uma linha para exibicao no terminal.
         */
        [[nodiscard]] std::string summary() const;
    };

    class TlsContextFactory {
    public:
        /**
         * @brief Cria e configura o boost::asio::ssl::context para modo SERVER mTLS estrito.
         * Exige TLS 1.3, verify_peer | verify_fail_if_no_peer_cert e ancora estrita na CA privada.
         */
        static boost::asio::ssl::context create_server_context(const TlsConfig& config);

        /**
         * @brief Cria e configura o boost::asio::ssl::context para modo CLIENT mTLS estrito.
         * Exige TLS 1.3, verify_peer, autenticacao mutua com cert/key e ancora estrita na CA privada.
         */
        static boost::asio::ssl::context create_client_context(const TlsConfig& config);

        /**
         * @brief [US-13] Indica se o binario foi compilado em arquitetura ARM (ex: Raspberry Pi).
         */
        [[nodiscard]] static bool is_arm_hardware() noexcept;

        /**
         * @brief [US-13] Inspeciona um SSL_CTX do OpenSSL e retorna as otimizacoes ativas.
         */
        [[nodiscard]] static SslOptimizationInfo inspect_context_optimizations(
            boost::asio::ssl::context& ctx,
            bool lightweight_requested
        );

        /**
         * @brief [US-23] Audita um contexto TLS ja configurado, lendo diretamente do OpenSSL
         * a versao minima/maxima, as flags de protocolos legados, o modo de verificacao
         * e as cipher suites TLS 1.3 habilitadas.
         */
        [[nodiscard]] static TlsAuditReport audit_context(boost::asio::ssl::context& ctx);

    private:
        static void configure_common_tls13(boost::asio::ssl::context& ctx, bool lightweight_mode, bool is_server);
        static void setup_verify_callback(boost::asio::ssl::context& ctx,
            const std::optional<std::string>& expected_cn,
            const std::string& role);
    };
} // namespace paping::net
