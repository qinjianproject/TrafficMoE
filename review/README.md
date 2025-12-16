# experts.png

To evaluate the specialization and differentiation of expert models, we recorded the number of tokens processed by each expert at different positions in the input from six datasets during inference. To better observe the types of tokens each expert specializes in, we converted these counts into proportions, as illustrated in this figure. 

From the figure, it is evident that image-related tokens are predominantly assigned to the first expert, which processes no less than 37.99% of image tokens across all six datasets. This suggests that the first expert excels in handling visual representations. The second expert primarily deals with tokens related to statistical features, maintaining a proportion of at least 38.94% across all datasets. Meanwhile, the third and fourth experts focus more on tokens associated with readable field features, with their proportions never falling below 33.59% and 34.97%, respectively, in any of the six datasets. This distribution highlights the distinct roles of each expert, demonstrating clear specialization in processing different types of input tokens.

# model_param.png / model_performance.png

**Figure1: model_param.png**

**Figure2: model_performance.png**

To further validate the superiority of the sparse activation mechanism in the MoE architecture, we set the $N_e$ to 9 and $top_k$ to 3, constructing a model with a total parameter count of approximately 1B. We then compare this model with the LLaMA-3.2-1B-instruct model. Subsequently, we fine-tune both models on six datasets and measure the number of activated parameters during a single inference process. The results are presented in Figure 1. The experimental results show that TrafficMoE activates only 46% of its parameters. Additionally, Figure 2 illustrates the performance of the two models across the six datasets. TrafficMoE performs even better. This result indicates that, under the current input scale, more model parameters do not necessarily lead to better performance but may instead result in higher computational overhead.