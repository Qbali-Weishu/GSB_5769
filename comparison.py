#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
扫描结果对比验证脚本
用于验证扫描结果与预期结果是否一致
"""

import json
import logging
import sys
from typing import Dict, List, Any, Set, Tuple


def normalize_login(login: Dict[str, Any]) -> Tuple[str, int, str, str, str]:
    """
    标准化登录记录，便于对比
    
    处理规则：
    1. 所有字符串去除首尾空格
    2. 协议名转为小写
    3. Redis协议的用户名统一为空字符串（因为Redis不使用用户名认证）
    
    Returns:
        (host, port, protocol, username, password)
    """
    host = login.get("host", "").strip().lower()
    port = int(login.get("port", 0))
    protocol = login.get("protocol", "").strip().lower()
    username = login.get("username", "").strip()
    password = login.get("password", "").strip()
    
    if protocol == "redis":
        username = ""
    
    return (host, port, protocol, username, password)


def load_expected_results(filepath: str) -> List[Dict[str, Any]]:
    """
    加载预期结果文件
    """
    with open(filepath, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    if "expected_logins" in data:
        return data["expected_logins"]
    elif "successful_logins" in data:
        return data["successful_logins"]
    else:
        return data if isinstance(data, list) else []


def compare_results(
    actual_results: List[Dict[str, Any]],
    expected_file: str,
    logger: logging.Logger = None
) -> Dict[str, Any]:
    """
    对比实际扫描结果与预期结果
    
    Args:
        actual_results: 实际扫描结果列表
        expected_file: 预期结果文件路径
        logger: 日志记录器
    
    Returns:
        包含对比统计和详情的字典
    """
    if logger is None:
        logger = logging.getLogger(__name__)
    
    logger.info("=" * 60)
    logger.info("对比验证扫描结果")
    logger.info("=" * 60)
    
    expected_results = load_expected_results(expected_file)
    
    logger.info(f"预期结果数量: {len(expected_results)}")
    logger.info(f"实际结果数量: {len(actual_results)}")
    
    expected_set: Set[Tuple[str, int, str, str, str]] = set()
    expected_details: Dict[Tuple, Dict] = {}
    
    for login in expected_results:
        key = normalize_login(login)
        expected_set.add(key)
        expected_details[key] = login
        logger.debug(f"预期: {key}")
    
    actual_set: Set[Tuple[str, int, str, str, str]] = set()
    actual_details: Dict[Tuple, Dict] = {}
    
    for login in actual_results:
        key = normalize_login(login)
        actual_set.add(key)
        actual_details[key] = login
        logger.debug(f"实际: {key}")
    
    matched = expected_set & actual_set
    missing = expected_set - actual_set
    unexpected = actual_set - expected_set
    
    logger.info("-" * 60)
    logger.info("对比统计:")
    logger.info(f"  预期总数: {len(expected_set)}")
    logger.info(f"  实际总数: {len(actual_set)}")
    logger.info(f"  ✓ 匹配成功: {len(matched)}")
    logger.info(f"  ✗ 遗漏 (未检测到): {len(missing)}")
    logger.info(f"  ✗ 误报 (错误检测): {len(unexpected)}")
    
    if missing:
        logger.warning("-" * 60)
        logger.warning("⚠ 遗漏的登录记录 (应该检测到但未检测到):")
        for item in sorted(missing):
            host, port, protocol, username, password = item
            detail = expected_details.get(item, {})
            desc = detail.get("description", "")
            if desc:
                logger.warning(f"  - {protocol}://{host}:{port} - {username}:{password} ({desc})")
            else:
                logger.warning(f"  - {protocol}://{host}:{port} - {username}:{password}")
    
    if unexpected:
        logger.warning("-" * 60)
        logger.warning("⚠ 误报的登录记录 (不应该检测到但检测到了):")
        for item in sorted(unexpected):
            host, port, protocol, username, password = item
            logger.warning(f"  - {protocol}://{host}:{port} - {username}:{password}")
    
    logger.info("-" * 60)
    
    success = len(missing) == 0 and len(unexpected) == 0
    
    if success:
        logger.info("✓ 验证通过! 扫描结果与预期完全一致")
    else:
        logger.error("✗ 验证失败! 扫描结果与预期不一致")
    
    logger.info("=" * 60)
    
    result = {
        "success": success,
        "statistics": {
            "expected_count": len(expected_set),
            "actual_count": len(actual_set),
            "matched_count": len(matched),
            "missing_count": len(missing),
            "unexpected_count": len(unexpected)
        },
        "details": {
            "matched": [
                {
                    "host": h, "port": p, "protocol": pr, 
                    "username": u, "password": pa
                }
                for h, p, pr, u, pa in sorted(matched)
            ],
            "missing": [
                {
                    "host": h, "port": p, "protocol": pr, 
                    "username": u, "password": pa
                }
                for h, p, pr, u, pa in sorted(missing)
            ],
            "unexpected": [
                {
                    "host": h, "port": p, "protocol": pr, 
                    "username": u, "password": pa
                }
                for h, p, pr, u, pa in sorted(unexpected)
            ]
        }
    }
    
    return result


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='扫描结果对比验证工具')
    parser.add_argument('--actual', required=True, help='实际扫描结果文件路径 (JSON)')
    parser.add_argument('--expected', required=True, help='预期结果文件路径 (JSON)')
    parser.add_argument('--output', type=str, default=None, help='对比结果输出文件路径')
    
    args = parser.parse_args()
    
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )
    logger = logging.getLogger(__name__)
    
    with open(args.actual, 'r', encoding='utf-8') as f:
        actual_data = json.load(f)
    
    if "successful_logins" in actual_data:
        actual_results = actual_data["successful_logins"]
    elif isinstance(actual_data, list):
        actual_results = actual_data
    else:
        logger.error(f"无法识别的实际结果文件格式: {args.actual}")
        sys.exit(1)
    
    result = compare_results(actual_results, args.expected, logger)
    
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        logger.info(f"对比结果已保存到: {args.output}")
    
    sys.exit(0 if result["success"] else 1)


if __name__ == '__main__':
    main()
