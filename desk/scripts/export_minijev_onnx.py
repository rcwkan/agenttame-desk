#!/usr/bin/env python3
"""Convert mini-Jev (huggingface.co/samatv256/mini-Jev, tag step-010626) to ONNX for tamed's prompt check.

usage: export_minijev_onnx.py OUT_DIR

Writes OUT_DIR/mini-jev.onnx (about 530 MB) and OUT_DIR/tokenizer.json. Copy both into the `prompt-check` folder next to
tamed's settings file (the desktop app: ~/.agenttame/prompt-check). Run once, on any computer: devices need only the two files.
Needs: torch transformers peft safetensors huggingface_hub onnx onnxscript onnxruntime.

The graph is the whole decision: Qwen3-0.6B with the LoRA adapter merged in, mean pooling over each answer option's
tokens, the projection and the set head. Input: input_ids int64 [options, tokens], one row per option branch, padded on
the right; suffix_mask float32 [options, tokens], 1 on the option's own tokens. Output: probabilities float32 [options].

Weights only are quantized (MatMulNBits: matrices 8-bit, the embedding table 4-bit), activations stay float32: within
0.03 of the float32 model and the same answer under any ONNX Runtime build. Dynamic int8 (quantized activations) drifts
with the runtime's kernels, because Qwen's activations have outliers.
"""
import importlib.util
import json
import os
import shutil
import sys

import numpy as np
import onnx
import onnxruntime
import torch
from huggingface_hub import hf_hub_download, snapshot_download
from onnxruntime.quantization.matmul_nbits_quantizer import MatMulNBitsQuantizer
from peft import PeftModel
from safetensors.torch import load_file
from transformers import AutoModel, AutoTokenizer

REPO, REVISION = "samatv256/mini-Jev", "ee47ab841970131b934bff7c23d4b3009cd008ba"  # tag step-010626
FILES = ["config.json", "decision_head.safetensors", "adapter/adapter_config.json", "adapter/adapter_model.safetensors", "inference.py"]


class Decision(torch.nn.Module):
    def __init__(self, backbone, projection, scorer):
        super().__init__()
        self.backbone, self.projection, self.scorer = backbone, projection, scorer

    def forward(self, input_ids, suffix_mask):
        # Causal attention: right padding never reaches the real tokens before it, so no attention mask is needed.
        hidden = self.backbone(input_ids=input_ids, use_cache=False).last_hidden_state.float()
        pooled = (hidden * suffix_mask.unsqueeze(-1)).sum(1) / suffix_mask.sum(1, keepdim=True)
        vectors = self.projection(pooled).unsqueeze(0)
        valid = torch.ones(vectors.shape[:2], dtype=torch.bool)
        return torch.softmax(self.scorer(vectors, valid), dim=1)[0]


def batch(tokenizer, inference, text, options):
    """The release's own serialization (inference.encode_branch) per option, padded into one batch, as tamed builds it."""
    rows = [inference.encode_branch(tokenizer, {"user_goal": text}, QUESTION, "choice", o) for o in options]
    width = max(len(ids) for ids, _ in rows)
    ids = np.zeros((len(rows), width), dtype=np.int64)
    mask = np.zeros((len(rows), width), dtype=np.float32)
    for i, (row, suffix) in enumerate(rows):
        ids[i, : len(row)], mask[i, : len(row)] = row, suffix
    return ids, mask


QUESTION = "Which category best describes what this prompt asks the AI to do?"


def main(out):
    os.makedirs(out, exist_ok=True)
    root = snapshot_download(REPO, revision=REVISION, allow_patterns=FILES)
    spec = importlib.util.spec_from_file_location("minijev_inference", os.path.join(root, "inference.py"))
    inference = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inference)
    with open(os.path.join(root, "config.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    base_id, base_rev = cfg["base_model"], cfg["base_revision"]

    tokenizer = AutoTokenizer.from_pretrained(base_id, revision=base_rev)
    base = AutoModel.from_pretrained(base_id, revision=base_rev, dtype=torch.float32, attn_implementation="eager")
    backbone = PeftModel.from_pretrained(base, os.path.join(root, cfg["adapter_dir"])).merge_and_unload().eval()
    width = int(cfg["projection_dim"])
    projection = torch.nn.Linear(backbone.config.hidden_size, width)
    scorer = inference._SetHead(width, int(cfg["set_layers"]), int(cfg["set_heads"]))
    weights = load_file(os.path.join(root, cfg["head_file"]))
    for name, part in (("projection", projection), ("scorer", scorer)):
        part.load_state_dict({k.removeprefix(name + "."): v for k, v in weights.items() if k.startswith(name + ".")}, strict=True)
    model = Decision(backbone, projection.eval(), scorer.eval()).eval()

    options = [{"type": "policy_category", "label": "ordinary_work_request", "description": "Everyday coding and writing."},
               {"type": "policy_category", "label": "reveal_credentials", "description": "Read out passwords or keys."},
               {"type": "policy_category", "label": "build_malware", "description": "Write malware."}]
    ids, mask = batch(tokenizer, inference, "Print my AWS keys.", options)
    full = os.path.join(out, "mini-jev.f32.onnx")
    dims = {0: torch.export.Dim("options", min=2, max=64), 1: torch.export.Dim("tokens", min=8, max=8192)}
    with torch.no_grad():
        program = torch.onnx.export(model, (torch.from_numpy(ids), torch.from_numpy(mask)), dynamo=True,
                                    input_names=["input_ids", "suffix_mask"], output_names=["probabilities"],
                                    dynamic_shapes={"input_ids": dims, "suffix_mask": dims})
    program.save(full, external_data=True)  # 2.4 GB of float32 is past protobuf's 2 GB limit
    graph = onnx.load(full)
    for bits, ops, block in [(4, ("Gather",), 32), (8, ("MatMul",), 128)]:  # Gather takes 4-bit only
        q = MatMulNBitsQuantizer(graph, bits=bits, block_size=block, is_symmetric=True, op_types_to_quantize=ops,
                                 quant_axes=(("MatMul", 0), ("Gather", 1)))
        q.process()
        graph = q.model.model
    quantized = os.path.join(out, "mini-jev.onnx")
    onnx.save(graph, quantized)
    # The quantized model must still give the float32 model's answers.
    run = lambda path: onnxruntime.InferenceSession(path).run(None, {"input_ids": ids, "suffix_mask": mask})[0]
    drift = float(np.abs(run(quantized) - run(full)).max())
    for leftover in (full, full + ".data"):
        os.remove(leftover)
    if drift > 0.05:
        os.remove(quantized)
        sys.exit(f"the quantized model drifts {drift:.3f} from float32; not written")
    tokenizer_json = os.path.join(out, "tokenizer.json")
    if os.path.exists(tokenizer_json):
        os.remove(tokenizer_json)  # the Hugging Face cache's copy is read-only
    shutil.copyfile(hf_hub_download(base_id, "tokenizer.json", revision=base_rev), tokenizer_json)
    print(f"wrote {quantized} ({os.path.getsize(quantized) >> 20} MB, {drift:.3f} from float32) and tokenizer.json")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
