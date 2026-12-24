#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <vector>
#include <string>
#include <cstring>
#include <csignal>
#include <cerrno>
#include <filesystem>
#include <unistd.h>
#include <fcntl.h>
#include <pwd.h>
#include <poll.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <limits.h>
#include <openssl/evp.h>
#include <sqlite3.h>
#include <curl/curl.h>

namespace fs = std::filesystem;

// Конфигурация агента
const std::string WATCH_DIR = "/tmp/fim_test";
const std::string QUARANTINE_DIR = "/var/quarantine_fim";
const std::string DB_PATH = "/var/lib/fim_baseline.db";
const std::string API_URL = "https://httpbin.org";
const std::string AGENT_TOKEN = "prod-fim-agent-token-2026";

// Вычисление SHA-256 (OpenSSL 3.0 EVP API)
std::string calculate_sha256(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return "";

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return "";

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        return "";
    }

    char buffer[8192];
    while (file.read(buffer, sizeof(buffer))) {
        EVP_DigestUpdate(ctx, buffer, file.gcount());
    }
    if (file.gcount() > 0) {
        EVP_DigestUpdate(ctx, buffer, file.gcount());
    }

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    EVP_DigestFinal_ex(ctx, hash, &length);
    EVP_MD_CTX_free(ctx);

    std::stringstream ss;
    for (unsigned int i = 0; i < length; i++) {
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
    }
    return ss.str();
}

// Получение пути к исполняемому файлу процесса
std::string get_process_exe(pid_t pid) {
    if (pid <= 0) return "unknown";
    char path[PATH_MAX];
    std::string proc_exe = "/proc/" + std::to_string(pid) + "/exe";
    ssize_t len = readlink(proc_exe.c_str(), path, sizeof(path) - 1);
    if (len != -1) {
        path[len] = '\0';
        return std::string(path);
    }
    return "unknown";
}

// Получение имени пользователя процесса
std::string get_process_user(pid_t pid) {
    if (pid <= 0) return "unknown";
    std::string status_path = "/proc/" + std::to_string(pid) + "/status";
    std::ifstream file(status_path);
    std::string line;
    uid_t uid = 0;
    while (std::getline(file, line)) {
        if (line.rfind("Uid:", 0) == 0) {
            std::istringstream iss(line.substr(4));
            iss >> uid;
            break;
        }
    }
    struct passwd* pw = getpwuid(uid);
    return pw ? std::string(pw->pw_name) : std::to_string(uid);
}

// Инициализация локальной БД SQLite с правами 600
sqlite3* init_db() {
    sqlite3* db;
    if (sqlite3_open(DB_PATH.c_str(), &db) != SQLITE_OK) {
        std::cerr << "[CRITICAL] Ошибка открытия БД SQLite: " << DB_PATH << "\n";
        exit(1);
    }
    chmod(DB_PATH.c_str(), 0600);

    const char* sql =
        "CREATE TABLE IF NOT EXISTS baseline (path TEXT PRIMARY KEY, hash TEXT, mode INT, uid INT, gid INT);"
        "CREATE TABLE IF NOT EXISTS alerts_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT, sent INT DEFAULT 0);";

    char* errMsg = nullptr;
    if (sqlite3_exec(db, sql, nullptr, nullptr, &errMsg) != SQLITE_OK) {
        std::cerr << "[CRITICAL] Ошибка SQL: " << errMsg << "\n";
        sqlite3_free(errMsg);
        exit(1);
    }
    return db;
}

// Добавление файла в базу эталонов
void add_to_baseline(sqlite3* db, const std::string& path) {
    struct stat st;
    if (stat(path.c_str(), &st) != 0 || S_ISDIR(st.st_mode)) return;
    std::string hash = calculate_sha256(path);

    sqlite3_stmt* stmt;
    const char* sql = "INSERT OR REPLACE INTO baseline (path, hash, mode, uid, gid) VALUES (?, ?, ?, ?, ?);";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, path.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, hash.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 3, st.st_mode);
        sqlite3_bind_int(stmt, 4, st.st_uid);
        sqlite3_bind_int(stmt, 5, st.st_gid);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
    std::cout << "[BASELINE] Эталон: " << path << " | SHA256: " << hash.substr(0, 16) << "...\n";
}

// Рекурсивное заполнение эталонов при старте
void scan_directory_baseline(sqlite3* db, const std::string& dir) {
    for (const auto& entry : fs::recursive_directory_iterator(dir)) {
        if (entry.is_regular_file()) {
            add_to_baseline(db, entry.path().string());
        }
    }
}

// Проверка целостности файла (контент, права, владелец, создание, удаление)
bool check_integrity(sqlite3* db, const std::string& path, std::string& old_hash, std::string& new_hash, std::string& reason) {
    struct stat st;
    bool exists = (stat(path.c_str(), &st) == 0);
    if (exists && S_ISDIR(st.st_mode)) return false;

    sqlite3_stmt* stmt;
    const char* sql = "SELECT hash, mode, uid, gid FROM baseline WHERE path = ?;";
    sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, path.c_str(), -1, SQLITE_TRANSIENT);

    bool violation = false;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        old_hash = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        int old_mode = sqlite3_column_int(stmt, 1);
        int old_uid = sqlite3_column_int(stmt, 2);
        int old_gid = sqlite3_column_int(stmt, 3);

        if (!exists) {
            new_hash = "DELETED";
            reason = "FILE_DELETED";
            violation = true;
        } else {
            new_hash = calculate_sha256(path);
            if (old_hash != new_hash) {
                reason = "CONTENT_MODIFIED";
                violation = true;
            } else if (old_mode != (int)st.st_mode || old_uid != (int)st.st_uid || old_gid != (int)st.st_gid) {
                reason = "ATTRIBUTES_CHANGED";
                violation = true;
            }
        }
    } else if (exists) {
        old_hash = "NONE";
        new_hash = calculate_sha256(path);
        reason = "UNAUTHORIZED_FILE_CREATED";
        violation = true;
    }

    sqlite3_finalize(stmt);
    return violation;
}

// Шаг 1: Белый список
bool is_whitelisted(pid_t pid, const std::string& exe_path) {
    if (pid <= 1 || pid == getpid()) return true;
    if (exe_path.find("/systemd") != std::string::npos ||
        exe_path.find("/sshd") != std::string::npos ||
        exe_path.find("/init") != std::string::npos) {
        return true;
    }
    return false;
}

// Строгий протокол реагирования и форензики
void respond_and_forensics(pid_t pid, const std::string& exe_path, std::string& status_out) {
    std::cout << "\n======================================================\n";
    std::cout << "[!!!] ИНЦИДЕНТ БЕЗОПАСНОСТИ! PID: " << pid << " | Процесс: " << exe_path << "\n";

    // Шаг 1. Белый список
    if (is_whitelisted(pid, exe_path)) {
        std::cout << "[STEP 1 - WHITELIST] Системный процесс в белом списке. Пропуск.\n";
        status_out = "WHITELISTED";
        std::cout << "======================================================\n";
        return;
    }

    // Шаг 2. Заморозка (SIGSTOP)
    if (kill(pid, SIGSTOP) != 0) {
        if (errno == ESRCH) {
            std::cout << "[STEP 2 - INFO] Процесс PID " << pid << " завершился до заморозки.\n";
            status_out = "EXITED_BEFORE_KILL";
        } else {
            perror("[STEP 2 - ERROR] SIGSTOP");
            status_out = "FAILED";
        }
        std::cout << "======================================================\n";
        return;
    }
    std::cout << "[STEP 2 - FREEZE] Процесс PID " << pid << " ЗАМОРОЖЕН (SIGSTOP).\n";

    // Шаг 3. Сбор улик в карантин
    std::string case_dir = QUARANTINE_DIR + "/incident_" + std::to_string(pid) + "_" + std::to_string(time(nullptr));
    mkdir(case_dir.c_str(), 0700);

    // 3.1 Извлечение бинарника по ссылке /proc/<PID>/exe (работает даже если файл удален с диска)
    std::string proc_exe = "/proc/" + std::to_string(pid) + "/exe";
    std::string saved_bin = case_dir + "/malware.bin";
    std::ifstream src(proc_exe, std::ios::binary);
    if (src) {
        std::ofstream dst(saved_bin, std::ios::binary);
        dst << src.rdbuf();
        src.close();
        dst.close();
        chmod(saved_bin.c_str(), 0000);
        std::cout << "[STEP 3.1 - FORENSICS] Бинарник изолирован (chmod 000): " << saved_bin << "\n";
    }

    // 3.2 Снятие дампа памяти + сжатие gzip
    kill(pid, SIGCONT);
    std::string dump_cmd = "gcore -o " + case_dir + "/memdump " + std::to_string(pid) + " >/dev/null 2>&1 && gzip -f " + case_dir + "/memdump.* 2>/dev/null";
    if (system(dump_cmd.c_str()) == 0) {
        std::cout << "[STEP 3.2 - FORENSICS] Дамп памяти снят и сжат в " << case_dir << "\n";
    } else {
        std::cout << "[STEP 3.2 - WARN] Дамп памяти не снят (проверьте наличие gdb).\n";
    }

    // Шаг 4. Ликвидация (SIGKILL)
    if (kill(pid, SIGKILL) == 0) {
        std::cout << "[STEP 4 - KILL] Процесс PID " << pid << " ЛИКВИДИРОВАН (SIGKILL).\n";
        status_out = "KILLED";
    } else {
        status_out = "ALREADY_DEAD";
    }
    std::cout << "======================================================\n";
}

// Буферизация в SQLite и отправка очереди алертов по HTTPS
void send_and_flush_alerts(sqlite3* db, const std::string& new_json) {
    if (!new_json.empty()) {
        sqlite3_stmt* stmt;
        const char* insert_sql = "INSERT INTO alerts_queue (payload) VALUES (?);";
        if (sqlite3_prepare_v2(db, insert_sql, -1, &stmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, new_json.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(stmt);
            sqlite3_finalize(stmt);
        }
    }

    sqlite3_stmt* select_stmt;
    const char* select_sql = "SELECT id, payload FROM alerts_queue WHERE sent = 0 ORDER BY id ASC;";
    if (sqlite3_prepare_v2(db, select_sql, -1, &select_stmt, nullptr) != SQLITE_OK) return;

    while (sqlite3_step(select_stmt) == SQLITE_ROW) {
        int id = sqlite3_column_int(select_stmt, 0);
        std::string payload = reinterpret_cast<const char*>(sqlite3_column_text(select_stmt, 1));

        CURL* curl = curl_easy_init();
        if (!curl) break;

        struct curl_slist* headers = nullptr;
        headers = curl_slist_append(headers, "Content-Type: application/json");
        std::string auth_header = "Authorization: Bearer " + AGENT_TOKEN;
        headers = curl_slist_append(headers, auth_header.c_str());

        curl_easy_setopt(curl, CURLOPT_URL, API_URL.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload.c_str());
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 3L);

        CURLcode res = curl_easy_perform(curl);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);

        if (res == CURLE_OK) {
            std::cout << "[NETWORK] Алерт #" << id << " успешно доставлен на сервер.\n";
            std::string upd = "UPDATE alerts_queue SET sent = 1 WHERE id = " + std::to_string(id) + ";";
            sqlite3_exec(db, upd.c_str(), nullptr, nullptr, nullptr);
        } else {
            std::cout << "[NETWORK] Нет сети (" << curl_easy_strerror(res) << "). Алерт #" << id << " ждет в очереди SQLite.\n";
            break;
        }
    }
    sqlite3_finalize(select_stmt);
}

int main() {
    if (geteuid() != 0) {
        std::cerr << "[ERROR] Запустите агента от имени root: sudo ./fim_agent\n";
        return 1;
    }

    std::ofstream ptrace_file("/proc/sys/kernel/yama/ptrace_scope");
    if (ptrace_file) {
        ptrace_file << "0";
        ptrace_file.close();
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);
    mkdir(WATCH_DIR.c_str(), 0755);
    mkdir(QUARANTINE_DIR.c_str(), 0700);

    std::string test_file = WATCH_DIR + "/secret_config.conf";
    {
        std::ofstream f(test_file);
        f << "CRITICAL_API_KEY=9988776655\nDB_PASSWORD=SuperSecretPassword!\n";
    }

    sqlite3* db = init_db();
    scan_directory_baseline(db, WATCH_DIR);

    // КОНТУР 1: Отслеживание содержимого файлов (FAN_CLASS_NOTIF -> готовый fd и PID)
    int fan_content_fd = fanotify_init(FAN_CLOEXEC | FAN_CLASS_NOTIF | FAN_NONBLOCK, O_RDONLY | O_LARGEFILE);
    if (fan_content_fd < 0) {
        perror("fanotify_init (content)");
        return 1;
    }

    if (fanotify_mark(fan_content_fd, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_CLOSE_WRITE, AT_FDCWD, WATCH_DIR.c_str()) < 0) {
        perror("fanotify_mark (content)");
        return 1;
    }

    // КОНТУР 2: Отслеживание прав доступа (chmod/chown), удаления и переименования
    int fan_attr_fd = fanotify_init(FAN_CLOEXEC | FAN_REPORT_DFID_NAME | FAN_NONBLOCK, O_RDONLY);
    if (fan_attr_fd < 0) {
        perror("fanotify_init (attr)");
        return 1;
    }

    if (fanotify_mark(fan_attr_fd, FAN_MARK_ADD, FAN_ATTRIB | FAN_DELETE | FAN_MOVED_TO | FAN_EVENT_ON_CHILD, AT_FDCWD, WATCH_DIR.c_str()) < 0) {
        perror("fanotify_mark (attr)");
        return 1;
    }

    std::cout << "=== FIM Агент запущен (Двойной контур fanotify). Охрана: " << WATCH_DIR << " ===\n";

    struct pollfd fds[2];
    fds[0].fd = fan_content_fd;
    fds[0].events = POLLIN;
    fds[1].fd = fan_attr_fd;
    fds[1].events = POLLIN;

    char buf[8192] __attribute__((aligned(alignof(struct fanotify_event_metadata))));

    while (true) {
        int ret = poll(fds, 2, -1);
        if (ret < 0) {
            if (errno == EINTR) continue;
            break;
        }

        // Обработка Контура 1 (Запись / модификация / создание)
        if (fds[0].revents & POLLIN) {
            while (true) {
                ssize_t len = read(fan_content_fd, buf, sizeof(buf));
                if (len <= 0) break;

                struct fanotify_event_metadata* metadata = (struct fanotify_event_metadata*)buf;
                while (FAN_EVENT_OK(metadata, len)) {
                    if (metadata->fd >= 0) {
                        char fd_path[PATH_MAX], file_path[PATH_MAX];
                        snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", metadata->fd);
                        ssize_t path_len = readlink(fd_path, file_path, sizeof(file_path) - 1);

                        if (path_len != -1) {
                            file_path[path_len] = '\0';
                            std::string target_file(file_path);

                            if (target_file.find(WATCH_DIR + "/") == 0) {
                                std::string old_hash, new_hash, reason;
                                if (check_integrity(db, target_file, old_hash, new_hash, reason)) {
                                    std::string exe = get_process_exe(metadata->pid);
                                    std::string user = get_process_user(metadata->pid);
                                    std::string status;

                                    respond_and_forensics(metadata->pid, exe, status);

                                    std::string json = "{\"event\":\"" + reason + "\",\"file\":\"" + target_file +
                                                       "\",\"old_hash\":\"" + old_hash + "\",\"new_hash\":\"" + new_hash +
                                                       "\",\"pid\":" + std::to_string(metadata->pid) +
                                                       ",\"process\":\"" + exe + "\",\"user\":\"" + user +
                                                       "\",\"status\":\"" + status + "\"}";

                                    std::cout << "[ALERT JSON] " << json << "\n";
                                    send_and_flush_alerts(db, json);
                                }
                            }
                        }
                        close(metadata->fd);
                    }
                    metadata = FAN_EVENT_NEXT(metadata, len);
                }
            }
        }

        // Обработка Контура 2 (Смена прав chmod/chown, удаление, подмена)
        if (fds[1].revents & POLLIN) {
            while (true) {
                ssize_t len = read(fan_attr_fd, buf, sizeof(buf));
                if (len <= 0) break;

                struct fanotify_event_metadata* metadata = (struct fanotify_event_metadata*)buf;
                while (FAN_EVENT_OK(metadata, len)) {
                    struct fanotify_event_info_header* info = (struct fanotify_event_info_header*)(metadata + 1);
                    if (info->info_type == FAN_EVENT_INFO_TYPE_DFID_NAME) {
                        struct fanotify_event_info_fid* fid = (struct fanotify_event_info_fid*)info;
                        struct file_handle* fh = (struct file_handle*)fid->handle;
                        const char* file_name = (const char*)(fid->handle + sizeof(struct file_handle) + fh->handle_bytes);

                        std::string target_file = WATCH_DIR + "/" + std::string(file_name);
                        std::string old_hash, new_hash, reason;

                        if (check_integrity(db, target_file, old_hash, new_hash, reason)) {
                            std::string exe = get_process_exe(metadata->pid);
                            std::string user = get_process_user(metadata->pid);
                            std::string status;

                            respond_and_forensics(metadata->pid, exe, status);

                            std::string json = "{\"event\":\"" + reason + "\",\"file\":\"" + target_file +
                                               "\",\"old_hash\":\"" + old_hash + "\",\"new_hash\":\"" + new_hash +
                                               "\",\"pid\":" + std::to_string(metadata->pid) +
                                               ",\"process\":\"" + exe + "\",\"user\":\"" + user +
                                               "\",\"status\":\"" + status + "\"}";

                            std::cout << "[ALERT JSON] " << json << "\n";
                            send_and_flush_alerts(db, json);
                        }
                    }
                    metadata = FAN_EVENT_NEXT(metadata, len);
                }
            }
        }
    }

    sqlite3_close(db);
    close(fan_content_fd);
    close(fan_attr_fd);
    curl_global_cleanup();

    return 0;
}

