# ==============================================================================
# Makefile para PaPing (Compativel com Linux, macOS e Windows/GitBash/MinGW)
# ==============================================================================

BUILD_DIR ?= build
BUILD_TYPE ?= Release

# Deteccao de SO
ifeq ($(OS),Windows_NT)
    HOST_OS := Windows
    VCPKG_DEFAULT := C:/vcpkg
    BIN_NAME := paping.exe
    TEST_BIN := paping_tests.exe
else
    HOST_OS := Linux
    VCPKG_DEFAULT := $(HOME)/vcpkg
    BIN_NAME := paping
    TEST_BIN := paping_tests
endif

# Raiz do vcpkg (usa variavel de ambiente se existir, senao usa padrao)
VCPKG_ROOT ?= $(VCPKG_DEFAULT)
VCPKG_TOOLCHAIN := $(VCPKG_ROOT)/scripts/buildsystems/vcpkg.cmake

# Configuracao de cores (se terminal suportar)
GREEN  := $(shell printf '\033[32m' 2>/dev/null)
CYAN   := $(shell printf '\033[36m' 2>/dev/null)
YELLOW := $(shell printf '\033[33m' 2>/dev/null)
RED    := $(shell printf '\033[31m' 2>/dev/null)
RESET  := $(shell printf '\033[0m'  2>/dev/null)

.PHONY: all configure build run test clean distclean info help

# Target padrao: apenas digitar "make"
all: build

# Configuracao com o CMake e vcpkg
configure:
	@echo "$(CYAN)==> [CMake] Configurando projeto ($(BUILD_TYPE))...$(RESET)"
	@echo "    SO: $(HOST_OS)"
	@echo "    Toolchain vcpkg: $(VCPKG_TOOLCHAIN)"
	@if [ -f "$(VCPKG_TOOLCHAIN)" ]; then \
		cmake -B $(BUILD_DIR) -S . \
			-DCMAKE_BUILD_TYPE=$(BUILD_TYPE) \
			-DCMAKE_TOOLCHAIN_FILE="$(VCPKG_TOOLCHAIN)"; \
	elif [ -d "$(BUILD_DIR)/vcpkg_installed/x64-linux" ]; then \
		echo "$(YELLOW)[AVISO] Toolchain vcpkg nao encontrado em $(VCPKG_TOOLCHAIN). Usando pacotes locais em $(BUILD_DIR)/vcpkg_installed/x64-linux.$(RESET)"; \
		cmake -B $(BUILD_DIR) -S . \
			-DCMAKE_BUILD_TYPE=$(BUILD_TYPE) \
			-DCMAKE_PREFIX_PATH="$(CURDIR)/$(BUILD_DIR)/vcpkg_installed/x64-linux"; \
	else \
		echo "$(YELLOW)[AVISO] vcpkg nao encontrado em $(VCPKG_TOOLCHAIN). Usando pacotes do sistema.$(RESET)"; \
		cmake -B $(BUILD_DIR) -S . \
			-DCMAKE_BUILD_TYPE=$(BUILD_TYPE); \
	fi

# Garante que o CMakeCache.txt existe antes de compilar
$(BUILD_DIR)/CMakeCache.txt:
	@$(MAKE) configure

# Compilacao paralela
build: $(BUILD_DIR)/CMakeCache.txt
	@echo "$(GREEN)==> [CMake] Compilando projeto...$(RESET)"
	cmake --build $(BUILD_DIR) --config $(BUILD_TYPE) --parallel

# Execucao do binario principal
run: build
	@echo "$(GREEN)==> [Execucao] Iniciando $(BIN_NAME)...$(RESET)"
	@if [ -f "$(BUILD_DIR)/$(BIN_NAME)" ]; then \
		./$(BUILD_DIR)/$(BIN_NAME) $(ARGS); \
	elif [ -f "$(BUILD_DIR)/$(BUILD_TYPE)/$(BIN_NAME)" ]; then \
		./$(BUILD_DIR)/$(BUILD_TYPE)/$(BIN_NAME) $(ARGS); \
	elif [ -f "$(BUILD_DIR)/Debug/$(BIN_NAME)" ]; then \
		./$(BUILD_DIR)/Debug/$(BIN_NAME) $(ARGS); \
	else \
		echo "$(RED)[ERRO] Binario $(BIN_NAME) nao encontrado no diretorio de build.$(RESET)"; \
		exit 1; \
	fi

# Execucao dos testes
test: build
	@if [ ! -f "tests/fixtures/certs/ca.crt" ]; then \
		echo "$(CYAN)==> Gerando certificados de teste...$(RESET)"; \
		python3 scripts/generate_test_certs.py; \
	fi
	@echo "$(CYAN)==> [CTest] Executando testes...$(RESET)"
	@ctest --test-dir $(BUILD_DIR) --output-on-failure -C $(BUILD_TYPE)

# Limpeza de artefatos de compilacao (mantem configuracao do CMake)
clean:
	@echo "$(YELLOW)==> [CMake] Limpando artefatos compilados...$(RESET)"
	@if [ -f "$(BUILD_DIR)/CMakeCache.txt" ]; then \
		cmake --build $(BUILD_DIR) --target clean 2>/dev/null || true; \
	fi

# Limpeza total (apaga pasta build/)
distclean:
	@echo "$(YELLOW)==> [CMake] Removendo diretorio de build ($(BUILD_DIR))...$(RESET)"
	cmake -E remove_directory $(BUILD_DIR)

# Informacoes de diagnostico do ambiente
info:
	@echo "$(CYAN)--- Diagnostico do Ambiente PaPing ---$(RESET)"
	@echo "SO Detectado    : $(HOST_OS)"
	@echo "Diretorio Build : $(BUILD_DIR)"
	@echo "Build Type      : $(BUILD_TYPE)"
	@echo "VCPKG_ROOT      : $(VCPKG_ROOT)"
	@echo "VCPKG Toolchain : $(VCPKG_TOOLCHAIN)"
	@echo "CMake Versao    : $$(cmake --version 2>/dev/null | head -n 1)"
	@echo "Compilador C++  : $$(c++ --version 2>/dev/null | head -n 1)"

# Ajuda
help:
	@echo "$(CYAN)PaPing - Comandos do Makefile$(RESET)"
	@echo ""
	@echo "  $(GREEN)make$(RESET)                  Configura (se necessario) e compila o projeto"
	@echo "  $(GREEN)make run [ARGS=\"...\"]$(RESET)  Compila e executa o binario principal"
	@echo "  $(GREEN)make test$(RESET)             Compila e roda os testes automatizados (CTest)"
	@echo "  $(GREEN)make configure$(RESET)        Forca reconfiguracao do CMake com vcpkg"
	@echo "  $(GREEN)make clean$(RESET)            Limpa os arquivos compilados (mantem configuracao)"
	@echo "  $(GREEN)make distclean$(RESET)        Remove completamente o diretorio de build"
	@echo "  $(GREEN)make info$(RESET)             Exibe diagnostico do compilador, vcpkg e sistema"
	@echo "  $(GREEN)make help$(RESET)             Exibe esta mensagem"
	@echo ""
	@echo "Variaveis customizaveis:"
	@echo "  VCPKG_ROOT   Caminho para instalacao do vcpkg (padrao: $(VCPKG_DEFAULT))"
	@echo "  BUILD_TYPE   Debug ou Release (padrao: $(BUILD_TYPE))"
	@echo "  ARGS         Argumentos passados ao rodar 'make run ARGS=\"...\"'"
