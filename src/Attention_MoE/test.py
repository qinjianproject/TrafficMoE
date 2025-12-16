import torch
import torch.nn as nn

# 假设输入数据：batch_size=2, seq_len=5, feature_dim=8
# 这里的 0 表示填充位置，其他值表示实际数据
input_data = torch.tensor([
    [1.0, 2.0, 3.0, 4.0, 0.0],  # 第一个序列，最后一个位置是填充
    [5.0, 6.0, 7.0, 0.0, 0.0]   # 第二个序列，最后两个位置是填充
])

# 假设我们已经设置了嵌入维度（embed_dim = 8）
embed_dim = 8  # 嵌入维度
num_heads = 2  # 注意力头数

# 创建一个 MultiheadAttention 模型
attention = nn.MultiheadAttention(embed_dim, num_heads)

# 假设目标是对序列进行分类，因此我们有一个对应的 mask
# 在这个例子中，填充的部分是0，我们可以用这个来创建 mask
# key_padding_mask = 1 表示该位置是填充位置，0 表示该位置是有效数据
key_padding_mask = (input_data == 0)  # 生成一个布尔 mask
print(key_padding_mask)
print(key_padding_mask.shape)

# 将 input_data 转换为 (seq_len, batch_size) 形状
input_data = input_data.transpose(0, 1)  # 转置成 (seq_len, batch_size)

# 添加一个嵌入层，模拟特征维度为 embed_dim
# 假设我们使用一个简单的线性层来映射原始数据到嵌入维度
linear = nn.Linear(1, embed_dim)  # 从1维映射到embed_dim维

# 将数据转换为形状为 (seq_len, batch_size, 1) 的张量，然后通过线性层得到嵌入
input_data = input_data.unsqueeze(-1).float()  # 转换为 (seq_len, batch_size, 1)
input_data = linear(input_data)  # 得到 (seq_len, batch_size, embed_dim)

print(input_data.shape)

# 使用 MultiheadAttention 进行计算
output, attn_output_weights = attention(input_data, input_data, input_data, key_padding_mask=key_padding_mask)

print("Output shape:", output.shape)
print("Attention Weights shape:", attn_output_weights.shape)


# import torch
# import torch.nn as nn

# # 假设嵌入维度为512，头数为8
# embed_dim = 512
# num_heads = 8
# dropout = 0.1

# # 初始化多头注意力层
# multihead_attn = nn.MultiheadAttention(embed_dim, num_heads, dropout=dropout)

# # 创建一些模拟的输入数据
# query = torch.randn(32, 10, embed_dim)  # (batch_size, sequence_length, embed_dim)
# key = torch.randn(48, 10, embed_dim)    # (batch_size, sequence_length, embed_dim)
# value = torch.randn(48, 10, embed_dim)  # (batch_size, sequence_length, embed_dim)

# # 计算多头注意力
# output, attn_output_weights = multihead_attn(query, key, value)

# print(output.shape)  # 应该输出 (10, 32, 512)，与query的shape一致