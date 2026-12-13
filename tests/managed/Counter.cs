namespace Example;
public static class Counter {
    public static int Sum(int[] values) {
        int result = 0;
        foreach (var value in values) result += value;
        return result;
    }
}
