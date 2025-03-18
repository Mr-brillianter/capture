# from elasticsearch import Elasticsearch

# def get_all_fields(index_name):
#     es = Elasticsearch()
#     mapping = es.indices.get_mapping(index=index_name)
#     fields = mapping[index_name]['mappings']['properties'].keys()
#     return fields

# index_name = 'your_index_name_here'
# all_fields = get_all_fields(index_name)
# print(all_fields)
