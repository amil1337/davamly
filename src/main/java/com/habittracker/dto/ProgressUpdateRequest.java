package com.habittracker.dto;

import jakarta.validation.constraints.NotNull;

public record ProgressUpdateRequest(@NotNull Action action) {
  public enum Action {
    INCREMENT, DECREMENT, COMPLETE, UNDO
  }
}
