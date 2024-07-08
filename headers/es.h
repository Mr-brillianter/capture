#include <iostream>
#include <string>
#include <curl/curl.h>
#include <thread>
#include <future>

class ElasticsearchUploader {
private:
    CURL *curl;  // 将curl声明为类的私有成员变量
    struct curl_slist *headers = nullptr;
public:
    // 构造函数
    ElasticsearchUploader() {
        // 初始化CURL
        curl_global_init(CURL_GLOBAL_ALL);
        curl  = curl_easy_init();
        headers = curl_slist_append(headers, "Content-Type: application/json");
    }

    // 析构函数
    ~ElasticsearchUploader() {
        if (curl) {
            curl_easy_cleanup(curl);  // 清理CURL句柄
        }
        if (headers) {
            curl_slist_free_all(headers);
        }
        // 清理CURL
        curl_global_cleanup();
    }

    // 接收CURL响应的回调函数，这里我们什么也不做以忽略响应内容
    static size_t curlWriteCallback(void *contents, size_t size, size_t nmemb, void *userp) {
        return size * nmemb; // 必须返回这个值，否则会被视为错误
    }

    // 向Elasticsearch上传JSON数据的函数
    void uploadJsonToElasticsearch(const std::string& url, const std::string& jsonStr) {
        if (curl) {
            CURLcode res;
            // 设置CURL选项
            curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, jsonStr.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, jsonStr.size());
            curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers); // 设置HTTP头部
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curlWriteCallback); // 设置响应处理函数，忽略响应内容

            // 重试机制
            int retries = 0;
            const int MAX_RETRIES = 5;
            do {
                // 执行CURL请求
                res = curl_easy_perform(curl);
                if (res == CURLE_OK) {
                    long response_code;
                    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response_code);
                    // 检查HTTP状态码
                    if (response_code == 429 && retries < MAX_RETRIES) { // 如果是HTTP 429，等待后重试
                        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
                        retries++;
                    } else {
                        break; // 成功或其他错误，退出循环
                    }
                }
            } while (retries < MAX_RETRIES);

            if (res != CURLE_OK || retries == MAX_RETRIES) {
                std::cerr << "CURL error code: " << res << std::endl; // 输出错误码
            }

        } else {
            std::cerr << "Failed to initialize CURL." << std::endl;
        }
    }

    void uploadJsonToElasticsearchAsync1(const std::string& url, const std::string& jsonStr) {
    std::thread([](const std::string& url, const std::string& jsonStr) {
        CURL* curl = curl_easy_init();
        if (curl) {
            CURLcode res;
            struct curl_slist* headers = nullptr;
            headers = curl_slist_append(headers, "Content-Type: application/json");
            
            // 设置CURL选项
            curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, jsonStr.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, jsonStr.size());
            curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers); // 设置HTTP头部
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curlWriteCallback); // 设置响应处理函数，忽略响应内容

            // 重试机制
            int retries = 0;
            const int MAX_RETRIES = 10;
            int retryDelay = 200;  
            do {
                // 执行CURL请求
                res = curl_easy_perform(curl);
                if (res == CURLE_OK) {
                    long response_code;
                    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response_code);
                    // 检查HTTP状态码
                    if (response_code == 429 && retries < MAX_RETRIES) { // 如果是HTTP 429，等待后重试
                        int waitTime = retryDelay * std::pow(2, retries); // Exponential backoff
                        std::this_thread::sleep_for(std::chrono::milliseconds(waitTime));
                        retries++;
                    } else {
                        break; // 成功或其他错误，退出循环
                    }
                }
            } while (retries < MAX_RETRIES);

            if (res != CURLE_OK || retries == MAX_RETRIES) {
                std::cerr << "CURL error code: " << res << std::endl; // 输出错误码
            }
            curl_slist_free_all(headers); // 释放HTTP头部列表
            curl_easy_cleanup(curl); // 清理CURL
        } else {
            std::cerr << "Failed to initialize CURL." << std::endl;
        }
    }, url, jsonStr).detach();    
}

void uploadJsonToElasticsearchAsync(const std::string& url, const std::string& jsonStr) {
    std::thread([](const std::string& url, const std::string& jsonStr) {
        //std::this_thread::sleep_for(std::chrono::seconds(2));

        CURL* curl = curl_easy_init();
        if (curl) {
            CURLcode res;
            struct curl_slist* headers = nullptr;
            headers = curl_slist_append(headers, "Content-Type: application/json");
            
            // 设置CURL选项
            curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, jsonStr.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, jsonStr.size());
            curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers); // 设置HTTP头部
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curlWriteCallback); // 设置响应处理函数，忽略响应内容

            // 重试机制
            int retries = 0;
            const int MAX_RETRIES = 10;
            int retryDelay = 200;  
            do {
                // 执行CURL请求
                res = curl_easy_perform(curl);
                if (res == CURLE_OK) {
                    long response_code;
                    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response_code);
                    // 检查HTTP状态码
                    if (response_code == 429 && retries < MAX_RETRIES) { // 如果是HTTP 429，等待后重试
                        int waitTime = retryDelay * std::pow(2, retries); // Exponential backoff
                        std::this_thread::sleep_for(std::chrono::milliseconds(waitTime));
                        retries++;
                    } else {
                        break; // 成功或其他错误，退出循环
                    }
                }
            } while (retries < MAX_RETRIES);

            if (res != CURLE_OK || retries == MAX_RETRIES) {
                std::cerr << "CURL error code: " << res << std::endl; // 输出错误码
            }
            curl_slist_free_all(headers); // 释放HTTP头部列表
            curl_easy_cleanup(curl); // 清理CURL
        } else {
            std::cerr << "Failed to initialize CURL." << std::endl;
        }
    }, url, jsonStr).detach(); 
}

};