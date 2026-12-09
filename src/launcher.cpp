#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#endif

namespace {
constexpr const char* dashboard_url = "http://127.0.0.1:8787";

std::filesystem::path executable_directory(const char* argv0) {
    std::error_code error;
    auto path = std::filesystem::absolute(argv0, error);
    return error ? std::filesystem::current_path() : path.parent_path();
}

bool start_daemon(const std::filesystem::path& directory) {
#ifdef _WIN32
    const auto binary = directory / "erebusd.exe";
    const auto command = "start /B \"\" \"" + binary.string() + "\"";
#else
    const auto binary = directory / "erebusd";
    const auto command = "nohup \"" + binary.string() + "\" >/dev/null 2>&1 &";
#endif
    return std::system(command.c_str()) == 0;
}

void open_dashboard() {
#ifdef _WIN32
    ShellExecuteA(nullptr, "open", dashboard_url, nullptr, nullptr, SW_SHOWNORMAL);
#elif __APPLE__
    std::system("open http://127.0.0.1:8787 >/dev/null 2>&1");
#else
    std::system("xdg-open http://127.0.0.1:8787 >/dev/null 2>&1");
#endif
}
}

int main(int argc, char** argv) {
    const auto directory = executable_directory(argc > 0 ? argv[0] : "erebus");
    std::error_code directory_error;
    std::filesystem::current_path(directory, directory_error);
    if (directory_error) {
        std::cerr << "Could not switch to the application directory.\n";
        return 1;
    }

    std::cout << "EREBUS Control Console\n";
    std::cout << "Type help to see available commands.\n\n";

    std::string command;
    while (true) {
        std::cout << "erebus> " << std::flush;
        if (!std::getline(std::cin, command)) break;
        if (command == "webui") {
            if (!start_daemon(directory)) {
                std::cout << "Could not start the Rust control service. Check that erebusd is beside this executable.\n";
                continue;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(700));
            open_dashboard();
            std::cout << "Opening " << dashboard_url << "\n";
        } else if (command == "help") {
            std::cout << "webui   Start the local control service and open the admin panel\n";
            std::cout << "status  Show the local dashboard address\n";
            std::cout << "exit    Close this console\n";
        } else if (command == "status") {
            std::cout << "Control panel: " << dashboard_url << "\n";
            std::cout << "VPN data plane: not implemented yet\n";
        } else if (command == "exit" || command == "quit") {
            break;
        } else if (!command.empty()) {
            std::cout << "Unknown command. Type help.\n";
        }
    }
    return 0;
}
