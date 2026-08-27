#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PDF文本提取与关键词统计工具
"""

import re
import os
from collections import Counter
import PyPDF2
import argparse
from typing import List, Dict, Tuple

class PDFKeywordAnalyzer:
    """PDF关键词分析器"""
    
    def __init__(self, stopwords_file: str = None):
        """
        初始化分析器
        
        Args:
            stopwords_file: 停用词文件路径（可选）
        """
        self.stopwords = self._load_stopwords(stopwords_file)
        
    def _load_stopwords(self, file_path: str = None) -> set:
        """加载停用词"""
        default_stopwords = {
            'the', 'a', 'an', 'and', 'or', 'but', 'if', 'while', 'for', 'with',
            'to', 'of', 'in', 'on', 'at', 'by', 'from', 'as', 'is', 'are',
            'was', 'were', 'be', 'been', 'being', 'this', 'that', 'these', 
            'those', 'it', 'its', 'he', 'she', 'they', 'them', 'we', 'our',
            'you', 'your', 'i', 'me', 'my', 'his', 'her', 'their', 'there',
            'here', 'where', 'when', 'why', 'how', 'all', 'any', 'both', 'each',
            'few', 'more', 'most', 'other', 'some', 'such', 'no', 'nor', 'not',
            'only', 'own', 'same', 'so', 'than', 'too', 'very', 's', 't', 'can',
            'will', 'just', 'don', 'should', 'now', 'about', 'into', 'over',
            'after', 'before', 'between', 'under', 'again', 'further', 'then',
            'once', 'here', 'there', 'during', 'above', 'below'
        }
        
        if file_path and os.path.exists(file_path):
            with open(file_path, 'r', encoding='utf-8') as f:
                additional_stopwords = set(f.read().split())
            return default_stopwords | additional_stopwords
        
        return default_stopwords
    
    def extract_text_from_pdf(self, pdf_path: str) -> str:
        """
        从PDF文件中提取文本
        
        Args:
            pdf_path: PDF文件路径
            
        Returns:
            提取的文本内容
        """
        if not os.path.exists(pdf_path):
            raise FileNotFoundError(f"PDF文件不存在: {pdf_path}")
        
        text = ""
        try:
            with open(pdf_path, 'rb') as file:
                pdf_reader = PyPDF2.PdfReader(file)
                page_count = len(pdf_reader.pages)
                print(f"正在处理PDF文件，共 {page_count} 页...")
                
                for page_num in range(page_count):
                    page = pdf_reader.pages[page_num]
                    page_text = page.extract_text()
                    if page_text:
                        text += page_text + "\n"
                    else:
                        print(f"警告: 第 {page_num + 1} 页无法提取文本")
                        
        except Exception as e:
            raise Exception(f"PDF处理失败: {str(e)}")
        
        return text
    
    def preprocess_text(self, text: str) -> List[str]:
        """
        文本预处理：分词、去除标点、过滤停用词
        
        Args:
            text: 原始文本
            
        Returns:
            处理后的单词列表
        """
        # 转换为小写
        text = text.lower()
        
        # 使用正则表达式提取单词（保留连字符和撇号）
        words = re.findall(r'\b[a-z]+(?:[-'][a-z]+)*\b', text)
        
        # 过滤停用词和过短的词
        filtered_words = [word for word in words 
                         if word not in self.stopwords and len(word) > 2]
        
        return filtered_words
    
    def extract_keywords(self, text: str, top_n: int = 20, min_count: int = 1) -> List[Tuple[str, int]]:
        """
        提取关键词并统计频率
        
        Args:
            text: 文本内容
            top_n: 返回前N个关键词
            min_count: 最小出现次数
            
        Returns:
            关键词及频率列表
        """
        words = self.preprocess_text(text)
        word_freq = Counter(words)
        
        # 过滤低频词并按频率排序
        keywords = [(word, count) for word, count in word_freq.items() 
                   if count >= min_count]
        keywords.sort(key=lambda x: x[1], reverse=True)
        
        return keywords[:top_n]
    
    def analyze_pdf(self, pdf_path: str, top_n: int = 20, min_count: int = 1) -> Dict:
        """
        分析PDF文件，提取文本并统计关键词
        
        Args:
            pdf_path: PDF文件路径
            top_n: 返回关键词数量
            min_count: 关键词最小出现次数
            
        Returns:
            分析结果字典
        """
        # 提取文本
        text = self.extract_text_from_pdf(pdf_path)
        print(f"提取到文本长度: {len(text)} 字符")
        
        # 统计分析
        total_chars = len(text)
        total_words = len(self.preprocess_text(text))
        keywords = self.extract_keywords(text, top_n, min_count)
        
        # 生成报告
        report = {
            'file_name': os.path.basename(pdf_path),
            'total_chars': total_chars,
            'total_words': total_words,
            'keywords': keywords,
            'top_keywords': keywords[:top_n]
        }
        
        return report
    
    def save_report(self, report: Dict, output_file: str = None):
        """
        保存分析报告到文件
        
        Args:
            report: 分析报告字典
            output_file: 输出文件路径
        """
        if output_file is None:
            base_name = os.path.splitext(report['file_name'])[0]
            output_file = f"{base_name}_keywords.txt"
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(f"PDF关键词分析报告\n")
            f.write(f"{'='*50}\n")
            f.write(f"文件: {report['file_name']}\n")
            f.write(f"总字符数: {report['total_chars']}\n")
            f.write(f"总词数: {report['total_words']}\n")
            f.write(f"{'='*50}\n\n")
            f.write("关键词频率统计:\n")
            f.write("-" * 50 + "\n")
            
            for i, (word, count) in enumerate(report['top_keywords'], 1):
                f.write(f"{i:3}. {word:<20} 出现 {count:4} 次\n")
        
        print(f"报告已保存到: {output_file}")
        
        # 同时在控制台显示
        self.print_report(report)
    
    def print_report(self, report: Dict):
        """在控制台打印报告"""
        print(f"\nPDF关键词分析报告")
        print("="*50)
        print(f"文件: {report['file_name']}")
        print(f"总字符数: {report['total_chars']}")
        print(f"总词数: {report['total_words']}")
        print("="*50)
        print("\n关键词频率统计:")
        print("-"*50)
        
        for i, (word, count) in enumerate(report['top_keywords'], 1):
            print(f"{i:3}. {word:<20} 出现 {count:4} 次")


def main():
    """主函数"""
    parser = argparse.ArgumentParser(description='PDF文本提取与关键词统计工具')
    parser.add_argument('pdf_file', help='要分析的PDF文件路径')
    parser.add_argument('-n', '--top', type=int, default=20, 
                       help='显示前N个关键词（默认为20）')
    parser.add_argument('-m', '--min-count', type=int, default=1,
                       help='关键词最小出现次数（默认为1）')
    parser.add_argument('-s', '--stopwords', help='自定义停用词文件路径')
    parser.add_argument('-o', '--output', help='输出报告文件路径')
    
    args = parser.parse_args()
    
    try:
        # 创建分析器
        analyzer = PDFKeywordAnalyzer(args.stopwords)
        
        # 分析PDF
        report = analyzer.analyze_pdf(
            args.pdf_file,
            top_n=args.top,
            min_count=args.min_count
        )
        
        # 保存报告
        analyzer.save_report(report, args.output)
        
    except FileNotFoundError as e:
        print(f"错误: {e}")
        return 1
    except Exception as e:
        print(f"错误: {e}")
        return 1
    
    return 0


if __name__ == "__main__":
    # 示例用法（包含测试代码）
    import sys
    
    if len(sys.argv) > 1:
        exit(main())
    else:
        # 演示模式
        print("=== PDF关键词分析工具 ===")
        print("使用方法:")
        print("  python script.py <PDF文件路径> [选项]")
        print("\n选项:")
        print("  -n, --top: 显示前N个关键词（默认20）")
        print("  -m, --min-count: 关键词最小出现次数（默认1）")
        print("  -s, --stopwords: 自定义停用词文件")
        print("  -o, --output: 输出报告文件路径")
        print("\n示例:")
        print("  python script.py document.pdf -n 15 -m 2 -o report.txt")
        
        # 演示代码（如果存在示例PDF）
        demo_pdf = "sample.pdf"
        if os.path.exists(demo_pdf):
            print(f"\n正在进行示例分析: {demo_pdf}")
            analyzer = PDFKeywordAnalyzer()
            report = analyzer.analyze_pdf(demo_pdf)
            analyzer.print_report(report)
