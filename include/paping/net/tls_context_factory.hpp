#pragma once

#include <filesystem>
#include <string>
#include <optional>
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

    private:
        static void configure_common_tls13(boost::asio::ssl::context& ctx, bool lightweight_mode, bool is_server);
        static void setup_verify_callback(boost::asio::ssl::context& ctx,
            const std::optional<std::string>& expected_cn,
            const std::string& role);
    };
} // namespace paping::net
