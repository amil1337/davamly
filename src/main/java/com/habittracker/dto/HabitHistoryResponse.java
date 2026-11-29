package com.habittracker.dto;

import java.util.List;

public record HabitHistoryResponse(List<HeatmapDayResponse> heatmap, StatisticsResponse statistics) {}
