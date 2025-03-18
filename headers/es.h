#include <nlohmann/json.hpp>
#include<curl/curl.h>
#include <iostream>

struct MemoryStruct {
    char* memory;
    size_t size;
};

static size_t WriteCallback(void* contents, size_t size, size_t nmemb, void* userp) {
    size_t realsize = size * nmemb;
    struct MemoryStruct* mem = (struct MemoryStruct*)userp;

    char* ptr = (char*)realloc(mem->memory, mem->size + realsize + 1);
    if (ptr == NULL) {
        std::cerr << "Not enough memory (realloc returned NULL)\n";
        return 0;
    }

    mem->memory = ptr;
    memcpy(&(mem->memory[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->memory[mem->size] = 0;

    return realsize;
}

std::string uploadJsonToElasticsearch(const std::string& url, const std::string& jsonData) {
    CURL* curl;
    CURLcode res;
    struct curl_slist* headers = NULL;
    struct MemoryStruct chunk;

    chunk.memory = (char*)malloc(1);  // will be grown as needed by the realloc above
    chunk.size = 0;

    curl = curl_easy_init();
    if (!curl) {
        return "Error initializing CURL";
    }

    curl_easy_setopt(curl, CURLOPT_VERBOSE, 0L);
    // curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_STDERR, NULL);
    headers = curl_slist_append(headers, "Content-Type: application/json");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void*)&chunk);

    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, jsonData.c_str());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, jsonData.length());

    res = curl_easy_perform(curl);

    long responseCode;
    int maxRetries = 5;
    int retryDelay = 200;  
    int retries = 0;
    while (true) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &responseCode);
        if (res == CURLE_OK && responseCode == 200) {
            break;  // Success, break out of the loop
        }
        else if (retries < maxRetries && (res != CURLE_OK || responseCode == 429)) {
            int waitTime = retryDelay * std::pow(2, retries); // Exponential backoff
            std::this_thread::sleep_for(std::chrono::milliseconds(waitTime));
            retries++;
        } else {
            // Max retries hit or other errors, log and/or handle appropriately
            std::cout << "Failed after retries, last response code: " << responseCode << std::endl;
            break;
        }
    }

    std::string response(chunk.memory, chunk.size);

    // Clean up
    free(chunk.memory);
    curl_easy_cleanup(curl);
    curl_slist_free_all(headers);

    return response;
}
