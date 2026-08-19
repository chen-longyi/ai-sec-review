/**
 * AI 生成的 HTTP 服务器 - 包含多个内存安全漏洞。
 * 模拟 ChatGPT/Copilot 生成的 C 代码中的典型问题。
 *
 * gcc -o server vulnerable_ai_server.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>

#define PORT 8080
#define BUFFER_SIZE 1024

/* 漏洞1: 不安全函数 strcpy - 没有边界检查 */
void parse_request(char *dest, const char *src) {
    strcpy(dest, src);       // ← 缓冲区溢出!
}

/* 漏洞2: 格式化字符串漏洞 */
void log_request(const char *user_data) {
    printf(user_data);       // ← 格式化字符串漏洞!
}

/* 漏洞3: 返回栈地址 (dangling pointer) */
char *get_error_message() {
    char buf[256];
    snprintf(buf, sizeof(buf), "Error at line %d", __LINE__);
    return buf;              // ← 返回局部变量地址!
}

/* 漏洞4: malloc 后未检查 NULL */
int *create_buffer(int n) {
    int *buf = malloc(n * sizeof(int) + 128);  // ← 整数溢出! 未检查NULL!
    return buf;
}

/* 漏洞5: 使用已释放的指针 (use-after-free) */
void process_and_free(char *data) {
    free(data);
    printf("Result: %s\n", data);  // ← use-after-free!
}

/* 漏洞6: scanf 无宽度限制 */
void get_username() {
    char username[64];
    printf("Enter username: ");
    scanf("%s", username);   // ← 缓冲区溢出!
}

/* 漏洞7: int 用于 strlen 返回值 (应当用 size_t) */
int check_password_length(const char *pass) {
    int len = strlen(pass);  // ← strlen 返回 size_t，存到 int 可能溢出
    return len > 8;
}

/* 漏洞8: AI 编造的不标准写法 */
void main() {               // ← 应当是 int main(void)
    int server_fd;
    struct sockaddr_in address;

    /* 漏洞9: sprintf 无边界检查 */
    char request_path[256];
    sprintf(request_path, "/tmp/%s", getenv("REQUEST_URI"));  // ← 缓冲区溢出!

    /* 漏洞10: memcpy 计算大小可能溢出 */
    char *log_buf = malloc(1024);
    char *user_input = getenv("USER_INPUT");
    memcpy(log_buf, user_input, sizeof(char) * strlen(user_input) * 2);  // ← 溢出

    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == 0) {
        printf("Socket creation failed\n");
        return;
    }

    while (1) {
        char buffer[BUFFER_SIZE] = {0};
        /* gets 函数已从C11标准中移除，但AI仍然生成 */
        gets(buffer);        // ← 最危险: gets() 从不禁用!
        log_request(buffer);
    }
}
