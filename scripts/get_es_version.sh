curl http://localhost:9200/_nodes?pretty|grep "elasticsearch_version"
# 7.10.2

curl -X GET "localhost:9200/livetest/_count"

curl -X DELETE "localhost:9200/livetest"

curl -X GET "localhost:9200/_cat/indices?v"

tcpreplay --topspeed -i enp7s0 "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206_adjusted.pcap"

tcpreplay --mbps=1200 -i enp7s0 --loop 0 "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206_adjusted.pcap"

只处理不存占用  20000长度:229512  2000长度:27600
top -b  | grep live_uni_pac_at

/*
    long responseCode;
    int maxRetries = 5;
    int retryDelay = 200;  
    int retries = 0;
    while (true) {
        curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &responseCode);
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
*/