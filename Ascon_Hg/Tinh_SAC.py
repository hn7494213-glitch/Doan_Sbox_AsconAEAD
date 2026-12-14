"""
Tinh_SAC.py - Ma trận tiêu chuẩn thác chặt (SAC) của S-box 5 bit.
Hàng i: bit đầu vào x_i bị đảo; cột j: bit đầu ra y_j thay đổi.
Đánh số bit theo quy ước SP 800-232: x0 (từ S0) là bit CAO NHẤT của chỉ số, y0 là bit cao nhất
của đầu ra - cùng quy ước với ANF ở mục 2.4.1 của báo cáo.
Chọn S-box khi chạy (không cần sửa code).
"""
import numpy as np
from sboxes import chon_sbox

def calculate_sac_matrix(sbox_func, n_bits=5):
    """
    Tính toán Ma trận SAC (Dependency Matrix)
    Hàng i: Bit đầu vào bị đảo
    Cột j: Bit đầu ra bị thay đổi
    """
    size = 2**n_bits
    # Khởi tạo ma trận đếm sự thay đổi (5x5)
    dependency_matrix = np.zeros((n_bits, n_bits))

    for x in range(size):
        y = sbox_func(x)
        for i in range(n_bits):
            # Đảo bit x_i của đầu vào (x_i là bit thứ (n-1-i) tính từ bit thấp)
            x_prime = x ^ (1 << (n_bits - 1 - i))
            y_prime = sbox_func(x_prime)
            
            # Tính toán sự khác biệt đầu ra (XOR)
            diff = y ^ y_prime
            
            for j in range(n_bits):
                # Nếu bit y_j của đầu ra thay đổi, tăng biến đếm
                if (diff >> (n_bits - 1 - j)) & 1:
                    dependency_matrix[i][j] += 1

    # Chia cho tổng số đầu vào để ra xác suất
    sac_matrix = dependency_matrix / size
    return sac_matrix

def plot_sac_heatmap(matrix, name="S-box"):
    """ Vẽ heatmap của ma trận SAC (cần matplotlib) """
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        print("(Không có matplotlib: bỏ qua phần vẽ biểu đồ)")
        return
    plt.figure(figsize=(8, 6))
    plt.imshow(matrix, cmap='YlOrRd', interpolation='nearest', vmin=0, vmax=1)
    plt.colorbar(label='Xác suất thay đổi (Lý tưởng = 0.5)')
    
    n = matrix.shape[0]
    plt.xticks(range(n), [f'y{i}' for i in range(n)])
    plt.yticks(range(n), [f'x{i}' for i in range(n)])
    
    # Hiển thị giá trị số lên từng ô
    for i in range(n):
        for j in range(n):
            plt.text(j, i, f'{matrix[i, j]:.3f}', ha='center', va='center', color='black')

    plt.title(f'Ma trận Tiêu chuẩn Thác chặt (SAC) - {name}')
    plt.xlabel('Vị trí bit đầu ra')
    plt.ylabel('Vị trí bit đầu vào bị đảo')
    plt.show()

def main():
    n_bits = 5
    chon = chon_sbox()
    ve = input("Vẽ biểu đồ heatmap? (c/k, mặc định k): ").strip().lower() == "c"
    for name, sbox in chon:
        sac_results = calculate_sac_matrix(lambda x: sbox[x], n_bits)

        # Sai lệch là trị tuyệt đối của (Xác suất thực tế - 0.5)
        deviations = np.abs(sac_results - 0.5)
        avg_dev = np.mean(deviations)
        max_dev = np.max(deviations)
        n_bad = int(np.sum(deviations > 1e-12))

        print("=" * 50)
        print(f"PHÂN TÍCH TIÊU CHUẨN THÁC CHẶT (SAC) - {name}")
        print("=" * 50)
        print("Ma trận xác suất (hàng x0..x4, cột y0..y4):")
        print(sac_results)
        print("-" * 50)
        print(f"Sai lệch trung bình (Average Deviation): {avg_dev:.4f}")
        print(f"Sai lệch lớn nhất (Max Deviation):         {max_dev:.4f}")
        print(f"Số ô khác 0,5:                             {n_bad}/25")
        print("=" * 50)
        if ve:
            plot_sac_heatmap(sac_results, name)
    print("Ghi chú: Sai lệch càng gần 0, S-box càng thỏa mãn SAC tốt.")


if __name__ == "__main__":
    main()
