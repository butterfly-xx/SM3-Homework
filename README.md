#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>

// ===================== 常量定义 =====================
#define SM3_BLOCK_BITS 512          // 分组长度（bit）
#define SM3_BLOCK_BYTES (SM3_BLOCK_BITS / 8)  // 分组长度（字节）
#define SM3_DIGEST_BITS 256         // 哈希结果长度（bit）
#define SM3_DIGEST_BYTES (SM3_DIGEST_BITS / 8) // 哈希结果长度（字节）
#define SM3_IV_NUM 8                // 初始向量个数
#define SM3_EXPAND_W_NUM 68         // 扩展字W个数
#define SM3_EXPAND_W1_NUM 64        // 扩展字W'个数
#define SM3_ITER_ROUNDS 64          // 迭代轮数

// SM3初始向量（大端序，符合GB/T 32905-2016标准）
static const uint32_t SM3_IV[SM3_IV_NUM] = {
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E
};

// Tj常量（1-16轮:0x79CC4519，17-64轮:0x7A879D8A）
static const uint32_t SM3_Tj[SM3_ITER_ROUNDS] = {
    0x79CC4519, 0x79CC4519, 0x79CC4519, 0x79CC4519,
    0x79CC4519, 0x79CC4519, 0x79CC4519, 0x79CC4519,
    0x79CC4519, 0x79CC4519, 0x79CC4519, 0x79CC4519,
    0x79CC4519, 0x79CC4519, 0x79CC4519, 0x79CC4519,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A,
    0x7A879D8A, 0x7A879D8A, 0x7A879D8A, 0x7A879D8A
};

// ===================== 基础工具函数 =====================
/**
 * @brief 循环左移（32位）
 * @param x 输入值
 * @param n 左移位数（0<=n<32）
 * @return 左移结果
 */
static uint32_t sm3_rotl32(uint32_t x, uint8_t n) {
    n %= 32; // 确保移位位数在0-31之间
    return (x << n) | (x >> (32 - n));
}

/**
 * @brief 置换函数P0
 * @param x 输入值
 * @return P0(x) = x ^ (x<<<9) ^ (x<<<17)
 */
static uint32_t sm3_P0(uint32_t x) {
    return x ^ sm3_rotl32(x, 9) ^ sm3_rotl32(x, 17);
}

/**
 * @brief 置换函数P1
 * @param x 输入值
 * @return P1(x) = x ^ (x<<<15) ^ (x<<<23)
 */
static uint32_t sm3_P1(uint32_t x) {
    return x ^ sm3_rotl32(x, 15) ^ sm3_rotl32(x, 23);
}

/**
 * @brief 布尔函数FF（1-16轮用FF1，17-64轮用FF2）
 * @param x/y/z 输入值
 * @param round 迭代轮数（0-63）
 * @return FF结果
 */
static uint32_t sm3_FF(uint32_t x, uint32_t y, uint32_t z, uint8_t round) {
    if (round < 16) {
        return x ^ y ^ z; // FF1
    } else {
        return (x & y) | (x & z) | (y & z); // FF2
    }
}

/**
 * @brief 布尔函数GG（1-16轮用GG1，17-64轮用GG2）
 * @param x/y/z 输入值
 * @param round 迭代轮数（0-63）
 * @return GG结果
 */
static uint32_t sm3_GG(uint32_t x, uint32_t y, uint32_t z, uint8_t round) {
    if (round < 16) {
        return x ^ y ^ z; // GG1
    } else {
        return (x & y) | ((~x) & z); // GG2
    }
}

// ===================== 模块1：消息填充模块 =====================
/**
 * @brief 消息填充（严格遵循SM3标准）
 * @param input 原始输入数据（字节流）
 * @param input_len 原始数据长度（字节）
 * @param output 填充后的数据（需提前malloc，长度=填充后总字节数）
 * @return 填充后数据长度（字节）
 */
size_t sm3_padding(const uint8_t* input, size_t input_len, uint8_t** output) {
    if (input == NULL || output == NULL) {
        fprintf(stderr, "填充函数输入指针为空！\n");
        exit(EXIT_FAILURE);
    }

    // 1. 计算原始长度（bit）
    uint64_t input_bits = (uint64_t)input_len * 8;
    
    // 2. 计算需要填充的0个数（bit）：使l+1+k ≡ 448 mod 512
    size_t pad_0_bits = (448 - (input_bits + 1) % 512) % 512;
    
    // 3. 填充后总长度（字节）= 原始长度 + 1(0x80) + pad_0_bytes + 8(64bit长度)
    size_t pad_0_bytes = pad_0_bits / 8;
    size_t total_bytes = input_len + 1 + pad_0_bytes + 8;
    
    // 4. 分配内存并初始化
    *output = (uint8_t*)malloc(total_bytes);
    if (*output == NULL) {
        fprintf(stderr, "填充内存分配失败！\n");
        exit(EXIT_FAILURE);
    }
    memset(*output, 0, total_bytes);
    
    // 5. 拷贝原始数据
    memcpy(*output, input, input_len);
    
    // 6. 填充1个1bit（对应字节0x80）
    (*output)[input_len] = 0x80;
    
    // 7. 填充64bit原始长度（大端序）
    for (int i = 0; i < 8; i++) {
        (*output)[total_bytes - 8 + i] = (uint8_t)(input_bits >> (56 - 8*i));
    }
    
    return total_bytes;
}

// ===================== 模块2：分组处理模块 =====================
/**
 * @brief 分组扩展（生成W和W'）
 * @param block 512bit分组数据
 * @param W 输出68个32bit扩展字（需提前初始化）
 * @param W1 输出64个32bit扩展字（需提前初始化）
 */
void sm3_block_expand(const uint8_t* block, uint32_t* W, uint32_t* W1) {
    if (block == NULL || W == NULL || W1 == NULL) {
        fprintf(stderr, "分组扩展函数输入指针为空！\n");
        exit(EXIT_FAILURE);
    }

    // 1. 生成W[0-15]：分组拆分为16个32bit大端字
    for (int j = 0; j < 16; j++) {
        W[j] = (uint32_t)block[j*4] << 24 |
               (uint32_t)block[j*4+1] << 16 |
               (uint32_t)block[j*4+2] << 8 |
               (uint32_t)block[j*4+3];
    }
    
    // 2. 生成W[16-67]
    for (int j = 16; j < SM3_EXPAND_W_NUM; j++) {
        uint32_t tmp = W[j-16] ^ W[j-9] ^ sm3_rotl32(W[j-3], 15);
        W[j] = sm3_P1(tmp) ^ sm3_rotl32(W[j-13], 7) ^ W[j-6];
    }
    
    // 3. 生成W'[0-63] = W[j] ^ W[j+4]
    for (int j = 0; j < SM3_EXPAND_W1_NUM; j++) {
        W1[j] = W[j] ^ W[j+4];
    }
}

// ===================== 模块3：压缩函数模块 =====================
/**
 * @brief 单分组压缩（修复核心更新逻辑）
 * @param iv 输入初始向量（8个32bit）
 * @param block 512bit分组数据
 * @param new_iv 输出压缩后的新向量（8个32bit）
 */
void sm3_compress(const uint32_t* iv, const uint8_t* block, uint32_t* new_iv) {
    if (iv == NULL || block == NULL || new_iv == NULL) {
        fprintf(stderr, "压缩函数输入指针为空！\n");
        exit(EXIT_FAILURE);
    }

    uint32_t W[SM3_EXPAND_W_NUM] = {0};
    uint32_t W1[SM3_EXPAND_W1_NUM] = {0};
    uint32_t A, B, C, D, E, F, G, H;
    uint32_t SS1, SS2, TT1, TT2;
    
    // 1. 分组扩展
    sm3_block_expand(block, W, W1);
    
    // 2. 初始化压缩寄存器（拷贝IV）
    A = iv[0]; B = iv[1]; C = iv[2]; D = iv[3];
    E = iv[4]; F = iv[5]; G = iv[6]; H = iv[7];
    
    // 3. 64轮迭代（严格遵循SM3标准的寄存器更新逻辑）
    for (int j = 0; j < SM3_ITER_ROUNDS; j++) {
        // 计算SS1：修复Tj移位位数（标准是j，不是j%32）
        SS1 = sm3_rotl32((sm3_rotl32(A, 12) + E + sm3_rotl32(SM3_Tj[j], j)), 7);
        SS2 = SS1 ^ sm3_rotl32(A, 12);
        
        // 计算TT1、TT2
        TT1 = sm3_FF(A, B, C, j) + D + SS2 + W1[j];
        TT2 = sm3_GG(E, F, G, j) + H + SS1 + W[j];
        
        // 核心修复：SM3标准的寄存器并行更新逻辑
        D = C;
        C = sm3_rotl32(B, 9);
        B = A;
        A = TT1;
        H = G;
        G = sm3_rotl32(F, 19);
        F = E;
        E = sm3_P0(TT2);
    }
    
    // 4. 与原始IV异或，生成新IV
    new_iv[0] = iv[0] ^ A;
    new_iv[1] = iv[1] ^ B;
    new_iv[2] = iv[2] ^ C;
    new_iv[3] = iv[3] ^ D;
    new_iv[4] = iv[4] ^ E;
    new_iv[5] = iv[5] ^ F;
    new_iv[6] = iv[6] ^ G;
    new_iv[7] = iv[7] ^ H;
}

// ===================== 模块4：核心哈希接口 =====================
/**
 * @brief SM3核心哈希函数
 * @param input 输入数据（字节流）
 * @param input_len 输入数据长度（字节）
 * @param output 输出哈希结果（32字节，大端序）
 * @return 0:成功，-1:失败
 */
int sm3_hash(const uint8_t* input, size_t input_len, uint8_t* output) {
    if (input == NULL || output == NULL) {
        fprintf(stderr, "哈希函数输入/输出指针为空！\n");
        return -1;
    }
    if (input_len > (size_t)(-1) - SM3_BLOCK_BYTES) { // 防止长度溢出
        fprintf(stderr, "输入数据长度超出限制！\n");
        return -1;
    }
    
    // 1. 消息填充
    uint8_t* pad_data = NULL;
    size_t pad_len = sm3_padding(input, input_len, &pad_data);
    
    // 2. 初始化IV
    uint32_t iv[SM3_IV_NUM] = {0};
    memcpy(iv, SM3_IV, sizeof(SM3_IV));
    
    // 3. 拆分分组并逐组压缩
    size_t block_num = pad_len / SM3_BLOCK_BYTES;
    for (size_t i = 0; i < block_num; i++) {
        const uint8_t* block = &pad_data[i * SM3_BLOCK_BYTES];
        uint32_t new_iv[SM3_IV_NUM] = {0};
        sm3_compress(iv, block, new_iv);
        memcpy(iv, new_iv, sizeof(iv)); // 更新IV
    }
    
    // 4. 将最终IV转换为32字节大端序输出
    for (int i = 0; i < SM3_IV_NUM; i++) {
        output[i*4] = (uint8_t)(iv[i] >> 24);
        output[i*4+1] = (uint8_t)(iv[i] >> 16);
        output[i*4+2] = (uint8_t)(iv[i] >> 8);
        output[i*4+3] = (uint8_t)iv[i];
    }
    
    // 5. 释放填充数据内存
    free(pad_data);
    return 0;
}

/**
 * @brief 字节流转十六进制字符串
 * @param input 输入字节流
 * @param input_len 字节流长度
 * @param output 输出十六进制字符串（需提前分配2*input_len+1字节空间）
 */
void sm3_bytes_to_hex(const uint8_t* input, size_t input_len, char* output) {
    if (input == NULL || output == NULL) {
        fprintf(stderr, "十六进制转换函数输入指针为空！\n");
        return;
    }
    const char* hex_chars = "0123456789abcdef";
    for (size_t i = 0; i < input_len; i++) {
        output[i*2] = hex_chars[(input[i] >> 4) & 0x0F];
        output[i*2+1] = hex_chars[input[i] & 0x0F];
    }
    output[input_len*2] = '\0'; // 字符串结束符
}

// ===================== 命令行工具接口 =====================
/**
 * @brief 读取文件为字节流
 * @param filename 文件名
 * @param file_len 输出文件长度（字节）
 * @return 文件字节流（需手动free）
 */
uint8_t* sm3_read_file(const char* filename, size_t* file_len) {
    if (filename == NULL || file_len == NULL) {
        fprintf(stderr, "文件读取函数输入指针为空！\n");
        exit(EXIT_FAILURE);
    }
    FILE* fp = fopen(filename, "rb");
    if (fp == NULL) {
        perror("文件打开失败");
        exit(EXIT_FAILURE);
    }
    
    // 获取文件长度
    fseek(fp, 0, SEEK_END);
    *file_len = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    
    // 分配内存并读取
    uint8_t* data = (uint8_t*)malloc(*file_len);
    if (data == NULL) {
        perror("文件内存分配失败");
        fclose(fp);
        exit(EXIT_FAILURE);
    }
    size_t read_len = fread(data, 1, *file_len, fp);
    if (read_len != *file_len) {
        fprintf(stderr, "文件读取失败：实际读取%zu字节，期望%zu字节\n", read_len, *file_len);
        fclose(fp);
        free(data);
        exit(EXIT_FAILURE);
    }
    
    fclose(fp);
    return data;
}

/**
 * @brief 打印使用帮助
 */
void sm3_usage(const char* prog_name) {
    printf("SM3哈希工具（符合GB/T 32905-2016国家标准）\n");
    printf("用法：%s [选项] [输入内容]\n", prog_name);
    printf("选项：\n");
    printf("  -s <字符串>   计算字符串的SM3哈希（支持UTF-8/GBK）\n");
    printf("  -f <文件名>   计算二进制文件的SM3哈希（图片/文档等）\n");
    printf("示例：\n");
    printf("  %s -s \"abc\"\n", prog_name);
    printf("  %s -f test.jpg\n", prog_name);
    exit(EXIT_FAILURE);
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        sm3_usage(argv[0]);
    }
    
    uint8_t* input_data = NULL;
    size_t input_len = 0;
    uint8_t digest[SM3_DIGEST_BYTES] = {0};
    char hex_digest[SM3_DIGEST_BYTES*2 + 1] = {0}; // 64+1=65字节
    
    // 处理字符串输入
    if (strcmp(argv[1], "-s") == 0) {
        input_len = strlen(argv[2]);
        input_data = (uint8_t*)argv[2];
    }
    // 处理文件输入
    else if (strcmp(argv[1], "-f") == 0) {
        input_data = sm3_read_file(argv[2], &input_len);
    }
    // 无效选项
    else {
        fprintf(stderr, "无效选项：%s\n", argv[1]);
        sm3_usage(argv[0]);
    }
    
    // 计算SM3哈希
    if (sm3_hash(input_data, input_len, digest) != 0) {
        fprintf(stderr, "SM3哈希计算失败！\n");
        if (strcmp(argv[1], "-f") == 0) free(input_data);
        exit(EXIT_FAILURE);
    }
    
    // 转换为十六进制并输出
    sm3_bytes_to_hex(digest, SM3_DIGEST_BYTES, hex_digest);
    printf("SM3哈希值：%s\n", hex_digest);
    
    // 释放文件内存
    if (strcmp(argv[1], "-f") == 0) {
        free(input_data);
    }
    
    return 0;
}
