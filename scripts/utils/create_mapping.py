from elasticsearch import Elasticsearch
import json
# 连接到Elasticsearch实例
es = Elasticsearch()
print("client state:",es.info())

# # 定义更新的映射
# mapping_update = {
#     "properties": {
#         "tv_sec": {
#             "type": "date",
#             "format": "epoch_second"
#         }
#     }
# }

# # 更新索引映射
# res = es.indices.put_mapping(
#     index=index_name,
#     body=mapping_update
# )

# 定义索引映射
index_body = {
    "mappings": {
        "properties": {
        "tv_sec": {
            "type": "date",
            "format": "epoch_second"
        }
    }
    }
}
# 创建索引
res = es.indices.create(index="live", body=index_body)

# 输出结果
print(res)
